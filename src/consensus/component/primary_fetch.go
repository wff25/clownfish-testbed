package component

import (
	"context"
	"sync"
	"time"
)

// Long retry intervals need more fetch slots.
const DefaultFetchRunners = 4
const LongRetryFetchRunners = 64
const FetchBatchPeers = 3

func FetchRunnersForRetry(retry time.Duration) int {
	if retry >= time.Second {
		return LongRetryFetchRunners
	}
	return DefaultFetchRunners
}

type PrimaryFetchJob struct {
	Needs    func() bool
	Complete <-chan struct{}
	Peers    func(map[int]bool) []int
	Request  func(context.Context, int) error
	Finish   func()
}

type primaryFetchTask struct {
	job        PrimaryFetchJob
	ctx        context.Context
	cancel     context.CancelFunc
	tried      map[int]bool
	running    bool
	eligible   time.Time
	once       sync.Once
	completion *primaryFetchCompletion
}

// Completion callbacks may already hold the body lock.
func (t *primaryFetchTask) needs() bool {
	return t.job.Needs()
}

func (t *primaryFetchTask) finish() {
	t.cancel()
	t.once.Do(func() {
		if t.job.Finish != nil {
			t.job.Finish()
		}
	})
}

// PrimaryFetcher schedules deduplicated requests on a bounded pool.
type PrimaryFetcher struct {
	mu               sync.Mutex
	jobs             map[string]*primaryFetchTask
	queue            []string
	wake, changed    chan struct{}
	ctx              context.Context
	cancel           context.CancelFunc
	workers, batch   int
	timeout          time.Duration
	once             sync.Once
	started          bool
	completionShards []*primaryFetchCompletion
	completionFree   []*primaryFetchCompletion
	completionWG     sync.WaitGroup
}

func NewPrimaryFetcher(workers, batch int, timeout time.Duration) *PrimaryFetcher {
	if workers < 1 {
		workers = 1
	}
	if batch < 1 {
		batch = 1
	}
	if timeout <= 0 {
		timeout = 300 * time.Millisecond
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &PrimaryFetcher{jobs: map[string]*primaryFetchTask{}, wake: make(chan struct{}, 1), changed: make(chan struct{}, 1), ctx: ctx, cancel: cancel, workers: workers, batch: batch, timeout: timeout}
}

// Configure sets worker limits and deadlines before the first request.
func (s *PrimaryFetcher) Configure(workers int, retry time.Duration) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.started || s.ctx.Err() != nil || workers < 1 || retry <= 0 {
		return false
	}
	s.workers = workers
	s.timeout = retry
	return true
}

func (s *PrimaryFetcher) signal() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
	select {
	case s.changed <- struct{}{}:
	default:
	}
}

func (s *PrimaryFetcher) Enqueue(name string, job PrimaryFetchJob) bool {
	s.mu.Lock()
	if s.ctx.Err() != nil || s.jobs[name] != nil {
		s.mu.Unlock()
		return false
	}
	ctx, cancel := context.WithCancel(s.ctx)
	now := time.Now()
	task := &primaryFetchTask{job: job, ctx: ctx, cancel: cancel, tried: map[int]bool{}, eligible: now}
	s.jobs[name] = task
	s.watchCompletionLocked(name, task)
	s.queue = append(s.queue, name)
	s.started = true
	s.mu.Unlock()
	s.once.Do(func() {
		go s.monitor()
		for i := 0; i < s.workers; i++ {
			go s.worker()
		}
	})
	s.signal()
	return true
}

func (s *PrimaryFetcher) next() (string, *primaryFetchTask) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for count := len(s.queue); count > 0; count-- {
		name := s.queue[0]
		s.queue = s.queue[1:]
		task := s.jobs[name]
		if task == nil || task.running {
			continue
		}
		if task.eligible.After(now) {
			s.queue = append(s.queue, name)
			continue
		}
		task.running = true
		return name, task
	}
	return "", nil
}

func (s *PrimaryFetcher) worker() {
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-s.wake:
		}
		name, task := s.next()
		if task == nil {
			continue
		}
		s.signal()
		again := s.batchOnce(name, task)
		s.mu.Lock()
		present := s.jobs[name] == task
		repeat := present && again && s.ctx.Err() == nil && task.ctx.Err() == nil
		if present {
			if repeat {
				task.running = false
				s.queue = append(s.queue, name)
			} else {
				delete(s.jobs, name)
				s.unwatchCompletionLocked(task)
			}
		}
		s.mu.Unlock()
		if !repeat {
			task.finish()
		}
		s.signal()
	}
}

func (s *PrimaryFetcher) batchOnce(name string, task *primaryFetchTask) bool {
	job := task.job
	if task.ctx.Err() != nil || !task.needs() {
		return false
	}
	peers := job.Peers(task.tried)
	if len(peers) == 0 {
		task.tried = map[int]bool{}
		peers = job.Peers(task.tried)
	}
	if len(peers) == 0 {
		return false
	}
	if len(peers) > s.batch {
		peers = peers[:s.batch]
	}
	batchCtx, batchCancel := context.WithCancel(task.ctx)
	defer batchCancel()
	type dispatchStart struct {
		ctx    context.Context
		cancel context.CancelFunc
		at     time.Time
	}
	started := make(chan dispatchStart, 1)
	results := make(chan struct{}, len(peers))
	var requests sync.WaitGroup
	firstPeer := peers[0]
	task.tried[firstPeer] = true
	requests.Add(1)
	go func() {
		defer requests.Done()
		defer func() { results <- struct{}{} }()
		if batchCtx.Err() != nil || !task.needs() {
			started <- dispatchStart{}
			return
		}
		at := time.Now()
		ctx, cancel := context.WithDeadline(batchCtx, at.Add(s.timeout))
		started <- dispatchStart{ctx: ctx, cancel: cancel, at: at}
		_ = job.Request(ctx, firstPeer)
	}()
	first := <-started
	if first.ctx == nil {
		requests.Wait()
		return false
	}
	ctx, cancel, now := first.ctx, first.cancel, first.at
	defer cancel()
	s.mu.Lock()
	task.eligible = now.Add(s.timeout)
	s.mu.Unlock()
	launched := 1
	for _, peer := range peers[1:] {
		if ctx.Err() != nil || !task.needs() {
			break
		}
		task.tried[peer] = true
		requests.Add(1)
		launched++
		go func(to int) {
			defer requests.Done()
			defer func() { results <- struct{}{} }()
			if ctx.Err() != nil || !task.needs() {
				return
			}
			_ = job.Request(ctx, to)
		}(peer)
	}
	// After dispatch, the monitor waits for the body until the original deadline.
	pending := launched
	for pending > 0 {
		select {
		case <-job.Complete:
			pending = 0
		case <-ctx.Done():
			pending = 0
		case <-results:
			pending--
		}
	}
	cancel()
	requests.Wait()
	return task.ctx.Err() == nil && task.needs()
}

func (s *PrimaryFetcher) monitor() {
	for {
		var earliest time.Time
		now := time.Now()
		ready := false
		s.mu.Lock()
		for _, task := range s.jobs {
			if task.running {
				continue
			}
			if task.eligible.After(now) {
				if earliest.IsZero() || task.eligible.Before(earliest) {
					earliest = task.eligible
				}
			} else {
				ready = true
			}
		}
		s.mu.Unlock()
		if ready {
			select {
			case s.wake <- struct{}{}:
			default:
			}
		}
		var timer *time.Timer
		var deadline <-chan time.Time
		if !earliest.IsZero() {
			timer = time.NewTimer(time.Until(earliest))
			deadline = timer.C
		}
		select {
		case <-s.ctx.Done():
			if timer != nil {
				timer.Stop()
			}
			return
		case <-s.changed:
		case <-deadline:
			select {
			case s.wake <- struct{}{}:
			default:
			}
		}
		if timer != nil {
			timer.Stop()
		}
	}
}

func (s *PrimaryFetcher) Cancel(name string) {
	s.cancelTask(name, nil)
}

// Match the task pointer in case its name was reused.
func (s *PrimaryFetcher) cancelTask(name string, expected *primaryFetchTask) {
	if s == nil {
		return
	}
	s.mu.Lock()
	task := s.jobs[name]
	if expected != nil && task != expected {
		s.mu.Unlock()
		return
	}
	delete(s.jobs, name)
	if task != nil {
		s.unwatchCompletionLocked(task)
	}
	running := task != nil && task.running
	s.mu.Unlock()
	if task != nil {
		task.cancel()
		if !running {
			task.finish()
		}
	}
	s.signal()
}

func (s *PrimaryFetcher) Close() {
	if s == nil {
		return
	}
	s.cancel()
	s.mu.Lock()
	jobs := s.jobs
	var queued []*primaryFetchTask
	for _, task := range jobs {
		s.unwatchCompletionLocked(task)
		if !task.running {
			queued = append(queued, task)
		}
	}
	s.jobs = map[string]*primaryFetchTask{}
	s.queue = nil
	s.mu.Unlock()
	for _, task := range jobs {
		task.cancel()
	}
	for _, task := range queued {
		task.finish()
	}
	s.signal()
}
