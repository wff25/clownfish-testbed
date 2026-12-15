package component

import "reflect"

// Each watcher reuses up to 1024 completion slots.
const primaryFetchCompletionSlots = 1024

type primaryFetchCompletion struct {
	tasks   map[*primaryFetchTask]string // guarded by PrimaryFetcher.mu
	changed chan struct{}
}

func (w *primaryFetchCompletion) signal() {
	select {
	case w.changed <- struct{}{}:
	default:
	}
}

// Caller holds s.mu. Run callbacks after unlocking.
func (s *PrimaryFetcher) watchCompletionLocked(name string, task *primaryFetchTask) {
	if task.job.Complete == nil {
		return
	}
	if len(s.completionFree) == 0 {
		watcher := &primaryFetchCompletion{tasks: make(map[*primaryFetchTask]string), changed: make(chan struct{}, 1)}
		s.completionShards = append(s.completionShards, watcher)
		s.completionFree = append(s.completionFree, watcher)
		s.completionWG.Add(1)
		go s.watchCompletions(watcher)
	}
	last := len(s.completionFree) - 1
	watcher := s.completionFree[last]
	watcher.tasks[task] = name
	task.completion = watcher
	if len(watcher.tasks) == primaryFetchCompletionSlots {
		s.completionFree = s.completionFree[:last]
	}
	watcher.signal()
}

func (s *PrimaryFetcher) unwatchCompletionLocked(task *primaryFetchTask) {
	watcher := task.completion
	if watcher == nil {
		return
	}
	if len(watcher.tasks) == primaryFetchCompletionSlots {
		s.completionFree = append(s.completionFree, watcher)
	}
	delete(watcher.tasks, task)
	task.completion = nil
	watcher.signal()
}

func (s *PrimaryFetcher) watchCompletions(watcher *primaryFetchCompletion) {
	defer func() {
		s.mu.Lock()
		s.mu.Unlock()
		s.completionWG.Done()
	}()
	for {
		cases := []reflect.SelectCase{
			{Dir: reflect.SelectRecv, Chan: reflect.ValueOf(s.ctx.Done())},
			{Dir: reflect.SelectRecv, Chan: reflect.ValueOf(watcher.changed)},
		}
		tasks := []*primaryFetchTask{nil, nil}
		names := []string{"", ""}
		var completed []*primaryFetchTask
		var completedNames []string
		s.mu.Lock()
		for task, name := range watcher.tasks {
			// Drain ready slots before rebuilding the select.
			select {
			case <-task.job.Complete:
				completed = append(completed, task)
				completedNames = append(completedNames, name)
				continue
			default:
			}
			cases = append(cases, reflect.SelectCase{Dir: reflect.SelectRecv, Chan: reflect.ValueOf(task.job.Complete)})
			tasks = append(tasks, task)
			names = append(names, name)
		}
		s.mu.Unlock()
		if len(completed) > 0 {
			for i, task := range completed {
				s.cancelTask(completedNames[i], task)
			}
			continue
		}
		chosen, _, _ := reflect.Select(cases)
		if chosen == 0 {
			return
		}
		if chosen >= 2 {
			s.cancelTask(names[chosen], tasks[chosen])
		}
	}
}
