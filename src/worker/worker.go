package worker

import (
	"context"
	"log"
	"math/rand/v2"
	"slices"
	"sort"
	"sync"
	"time"

	"clownfish/src/consensus/component"
	"clownfish/src/utils/hashTools"
	"clownfish/src/utils/serialize"
)

type WorkerNetwork interface {
	Broadcast(context context.Context, data []byte) error
	BroadcastWithReply(context context.Context, data []byte) ([][]byte, error)
	BroadcastWithReplyQuorum(context context.Context, data []byte, quorum int, accept func([]byte) bool) ([][]byte, error)
	Request(context context.Context, to int, data []byte) ([]byte, error)
	Receive(context context.Context) ([]byte, chan []byte, error)
}

type pendingProposal struct {
	OrderedSeq uint64

	Data        []byte
	Envelope    *ProposalEnvelope
	CommitAtAbs int64
	CommitAtRel float64
	CommitView  int
}

type observedProposal struct {
	Envelope *ProposalEnvelope
}

func max64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

func min64(a, b int64) int64 {
	if a < b {
		return a
	}
	return b
}

type Worker struct {
	orderedCommits  orderedCommitState
	orderedTxOwners map[transactionKey]orderedTxPosition
	roundDrainLock  sync.Mutex
	context         context.Context
	cancel          context.CancelFunc
	network         WorkerNetwork

	id       int
	n        int
	f        int
	config   WorkerConfig
	rand     *rand.Rand
	logLevel int
	log      *log.Logger

	// Angelfish active-proposer arrival gate.
	arrivalGateEnabled         bool
	arrivalGateActive          bool
	arrivalGateInitialized     bool
	arrivalGateScale           float64
	angelfishLatencyAccounting bool

	lock                              sync.Mutex
	prevProposeTime                   float64
	prevProposeIdx                    int
	nextArriveTime                    float64
	nextArriveIdx                     int
	transactions                      []*TransactionInfo
	rawInactiveDelayActiveInitialized bool
	rawInactiveDelayActive            bool
	rawInactiveDelayStart             map[int]float64
	rawInactiveDelayAccum             map[int]float64

	// batch / proposal resolution state
	batchLock                          sync.Mutex
	batchStore                         map[string]*Batch
	legacyBatchStore                   map[string]*Batch
	localCertifiedRefs                 map[string]*BatchInfo
	localCertifiedOrder                []string
	localBatchFirstSendStart           map[string]int64
	certInactiveDelayActiveInitialized bool
	certInactiveDelayActive            bool
	certifiedRefInactiveDelayStart     map[string]int64
	certifiedRefInactiveDelayAccum     map[string]int64
	certifiedRefInactiveDelayCarried   map[string]struct{}
	committedDigests                   map[string]struct{}
	pendingProposals                   map[string]*pendingProposal
	processedProposals                 map[string]struct{}
	observedProposals                  map[string]*observedProposal
	committedTx                        map[transactionKey]struct{}
	batchFetchLock                     sync.Mutex
	batchFetchStarted                  map[string]bool
	batchFetchTasks                    map[string]*batchFetchTask
	batchFetcher                       *component.PrimaryFetcher
	batchFetchRandom                   *rand.Rand

	startTime                   time.Time
	commitedNum                 int
	totalLatency                float64
	vertexConsensusLatencyCount int
	totalVertexConsensusLatency float64
	vertexSeq                   int
	statsWarmupViews            map[int]struct{}
	statsStarted                bool
	statsStartUnixNano          int64
	statsStartRelNano           float64
	statsEndUnixNano            int64

	OutputCh   chan *WorkerOutput
	outputOnce sync.Once
}

func NewWorker(id, n, f int, config WorkerConfig, network WorkerNetwork, logLevel int, log *log.Logger) *Worker {
	w := &Worker{
		id:        id,
		n:         n,
		f:         f,
		config:    config,
		network:   network,
		rand:      rand.New(rand.NewPCG(uint64(config.Seed1), uint64(config.Seed2))),
		logLevel:  logLevel,
		log:       log,
		lock:      sync.Mutex{},
		batchLock: sync.Mutex{},

		transactions:          make([]*TransactionInfo, 0),
		rawInactiveDelayStart: make(map[int]float64),
		rawInactiveDelayAccum: make(map[int]float64),

		batchStore:                       make(map[string]*Batch),
		legacyBatchStore:                 make(map[string]*Batch),
		localCertifiedRefs:               make(map[string]*BatchInfo),
		localCertifiedOrder:              make([]string, 0),
		localBatchFirstSendStart:         make(map[string]int64),
		certifiedRefInactiveDelayStart:   make(map[string]int64),
		certifiedRefInactiveDelayAccum:   make(map[string]int64),
		certifiedRefInactiveDelayCarried: make(map[string]struct{}),
		committedDigests:                 make(map[string]struct{}),
		pendingProposals:                 make(map[string]*pendingProposal),
		processedProposals:               make(map[string]struct{}),
		observedProposals:                make(map[string]*observedProposal),
		committedTx:                      make(map[transactionKey]struct{}),
		orderedTxOwners:                  make(map[transactionKey]orderedTxPosition),
		batchFetchStarted:                make(map[string]bool),
		batchFetchTasks:                  make(map[string]*batchFetchTask),
		batchFetcher:                     component.NewPrimaryFetcher(component.FetchRunnersForRetry(config.EffectiveFetchRetry()), workerBatchFetchPeers, config.EffectiveFetchRetry()),
		batchFetchRandom:                 rand.New(rand.NewPCG(uint64(config.Seed1)^0x64617461, uint64(config.Seed2)^0x6665746368)),

		statsWarmupViews: make(map[int]struct{}),
		OutputCh:         make(chan *WorkerOutput, 1000),
	}
	w.context, w.cancel = context.WithCancel(context.Background())
	return w
}

func (w *Worker) SetAngelfishArrivalGate(enabled bool) {
	w.lock.Lock()
	defer w.lock.Unlock()
	w.arrivalGateEnabled = enabled
	w.arrivalGateInitialized = false
	if enabled {
		w.arrivalGateActive = false
		w.arrivalGateScale = 0
		w.nextArriveTime = infinityTime()
		return
	}
	w.arrivalGateActive = true
	w.arrivalGateScale = 1
	w.scheduleNextArrivalFromUnsafe(w.currentRelativeTimeUnsafe())
}

func (w *Worker) SetAngelfishLatencyAccounting(enabled bool) {
	w.lock.Lock()
	w.angelfishLatencyAccounting = enabled
	w.rawInactiveDelayActiveInitialized = false
	w.rawInactiveDelayActive = false
	w.rawInactiveDelayStart = make(map[int]float64)
	w.rawInactiveDelayAccum = make(map[int]float64)
	w.lock.Unlock()

	w.batchLock.Lock()
	w.certInactiveDelayActiveInitialized = false
	w.certInactiveDelayActive = false
	w.certifiedRefInactiveDelayStart = make(map[string]int64)
	w.certifiedRefInactiveDelayAccum = make(map[string]int64)
	w.certifiedRefInactiveDelayCarried = make(map[string]struct{})
	w.batchLock.Unlock()

	if enabled && w.logLevel > 2 {
		w.log.Printf("[INFO] Worker Angelfish latency accounting enabled")
	}
}

func (w *Worker) startRawInactiveDelayForPendingUnsafe(nowRel float64) {
	for i := w.prevProposeIdx; i < w.nextArriveIdx; i++ {
		if _, exists := w.rawInactiveDelayStart[i]; exists {
			continue
		}
		w.rawInactiveDelayStart[i] = nowRel
	}
}

func (w *Worker) stopRawInactiveDelayUnsafe(nowRel float64) {
	for index, start := range w.rawInactiveDelayStart {
		if index < w.prevProposeIdx {
			delete(w.rawInactiveDelayStart, index)
			delete(w.rawInactiveDelayAccum, index)
			continue
		}
		if nowRel > start {
			w.rawInactiveDelayAccum[index] += nowRel - start
		}
		delete(w.rawInactiveDelayStart, index)
	}
}

func (w *Worker) updateRawInactiveDelayForActiveUnsafe(active bool) {
	if !w.angelfishLatencyAccounting {
		return
	}
	changed := !w.rawInactiveDelayActiveInitialized || w.rawInactiveDelayActive != active
	w.rawInactiveDelayActiveInitialized = true
	w.rawInactiveDelayActive = active
	if !changed {
		return
	}
	nowRel := w.currentRelativeTimeUnsafe()
	if active {
		w.stopRawInactiveDelayUnsafe(nowRel)
		return
	}
	w.startRawInactiveDelayForPendingUnsafe(nowRel)
}

func (w *Worker) applyRawInactiveDelayForRangeUnsafe(indexFrom, indexTo int) {
	if !w.angelfishLatencyAccounting {
		return
	}
	for i := indexFrom; i < indexTo; i++ {
		delay := w.rawInactiveDelayAccum[i]
		if delay > 0 && i >= 0 && i < len(w.transactions) && w.transactions[i] != nil {
			w.transactions[i].ArriveTime += delay
		}
		delete(w.rawInactiveDelayAccum, i)
		delete(w.rawInactiveDelayStart, i)
	}
}

func (w *Worker) startCertifiedInactiveDelayForRefsLocked(nowUnixNano int64) {
	if nowUnixNano <= 0 {
		return
	}
	for _, key := range w.localCertifiedOrder {
		ref, ok := w.localCertifiedRefs[key]
		if !ok || ref == nil || ref.FromID != w.id {
			continue
		}
		digestKey := ref.DigestKey()
		if digestKey == "" {
			continue
		}
		if _, committed := w.committedDigests[digestKey]; committed {
			continue
		}
		if _, carried := w.certifiedRefInactiveDelayCarried[digestKey]; carried {
			continue
		}
		if _, running := w.certifiedRefInactiveDelayStart[digestKey]; running {
			continue
		}
		w.certifiedRefInactiveDelayStart[digestKey] = nowUnixNano
	}
}

func (w *Worker) stopCertifiedInactiveDelayLocked(nowUnixNano int64) {
	for key, start := range w.certifiedRefInactiveDelayStart {
		if _, carried := w.certifiedRefInactiveDelayCarried[key]; carried {
			delete(w.certifiedRefInactiveDelayStart, key)
			continue
		}
		if nowUnixNano > start {
			w.certifiedRefInactiveDelayAccum[key] += nowUnixNano - start
		}
		delete(w.certifiedRefInactiveDelayStart, key)
	}
}

func (w *Worker) updateCertifiedInactiveDelayForActiveLocked(active bool, nowUnixNano int64) {
	if !w.angelfishLatencyAccounting {
		return
	}
	changed := !w.certInactiveDelayActiveInitialized || w.certInactiveDelayActive != active
	w.certInactiveDelayActiveInitialized = true
	w.certInactiveDelayActive = active
	if !changed {
		return
	}
	if active {
		w.stopCertifiedInactiveDelayLocked(nowUnixNano)
		return
	}
	w.startCertifiedInactiveDelayForRefsLocked(nowUnixNano)
}

func (w *Worker) markCertifiedRefInactiveDelayStartedLocked(key string, certifiedUnixNano int64) {
	if !w.angelfishLatencyAccounting || !w.certInactiveDelayActiveInitialized || w.certInactiveDelayActive {
		return
	}
	if key == "" || certifiedUnixNano <= 0 {
		return
	}
	if _, carried := w.certifiedRefInactiveDelayCarried[key]; carried {
		return
	}
	if _, running := w.certifiedRefInactiveDelayStart[key]; running {
		return
	}
	w.certifiedRefInactiveDelayStart[key] = certifiedUnixNano
}

func (w *Worker) finalizeCertifiedRefLatencyAdjustmentForProposalLocked(key string, ref *BatchInfo, proposalCreatedAt int64) {
	if !w.angelfishLatencyAccounting || key == "" || ref == nil {
		return
	}
	if _, carried := w.certifiedRefInactiveDelayCarried[key]; carried {
		return
	}
	delay := w.certifiedRefInactiveDelayAccum[key]
	if start, running := w.certifiedRefInactiveDelayStart[key]; running {
		if proposalCreatedAt > start {
			delay += proposalCreatedAt - start
		}
		delete(w.certifiedRefInactiveDelayStart, key)
	}
	delete(w.certifiedRefInactiveDelayAccum, key)
	if delay > ref.LatencyAdjustmentNs {
		ref.LatencyAdjustmentNs = delay
	}
	w.certifiedRefInactiveDelayCarried[key] = struct{}{}
}

func sanitizeActiveProposers(activeProposers []int) []int {
	if len(activeProposers) == 0 {
		return nil
	}
	cp := append([]int(nil), activeProposers...)
	slices.Sort(cp)
	out := cp[:0]
	prev := -1
	hasPrev := false
	for _, id := range cp {
		if id < 0 {
			continue
		}
		if hasPrev && id == prev {
			continue
		}
		out = append(out, id)
		prev = id
		hasPrev = true
	}
	return append([]int(nil), out...)
}

func containsNodeID(ids []int, target int) bool {
	for _, id := range ids {
		if id == target {
			return true
		}
	}
	return false
}

func (w *Worker) SetAngelfishActiveProposers(currentView int, nextActiveProposers []int) {
	_ = currentView
	activeProposers := sanitizeActiveProposers(nextActiveProposers)
	nextActive := containsNodeID(activeProposers, w.id)
	nowUnixNano := time.Now().UnixNano()
	w.lock.Lock()
	w.updateArrivalGateUnsafe(activeProposers)
	w.updateRawInactiveDelayForActiveUnsafe(nextActive)
	w.lock.Unlock()

	w.batchLock.Lock()
	w.updateCertifiedInactiveDelayForActiveLocked(nextActive, nowUnixNano)
	w.batchLock.Unlock()
}

func (w *Worker) Start() {
	w.lock.Lock()
	w.startTime = time.Now()
	w.scheduleNextArrivalFromUnsafe(0)
	w.nextArriveIdx = 0
	w.lock.Unlock()
	go w.arriveAndBroadcast()
	if w.network != nil {
		go w.receive()
	}
}

func (w *Worker) Stop() {
	w.cancel()
	w.orderedCommits.mu.Lock()
	w.orderedCommits.mu.Unlock()
	w.batchFetcher.Close()
	w.batchFetchLock.Lock()
	clear(w.batchFetchStarted)
	clear(w.batchFetchTasks)
	w.batchFetchLock.Unlock()
	w.orderedCommits.drainWG.Wait()
}

func (w *Worker) storeBatchLocked(batch *Batch) {
	if batch == nil {
		return
	}
	batch.EnsureMetadata()
	digestKey := batch.Digest.String()
	w.batchStore[digestKey] = batch
	w.legacyBatchStore[legacyBatchKey(batch.FromID, batch.IndexFrom, batch.IndexTo)] = batch
}

func (w *Worker) certificationThreshold() int {
	threshold := w.n - w.f
	if threshold > w.n {
		threshold = w.n
	}
	if threshold < 1 {
		threshold = 1
	}
	return threshold
}

func (w *Worker) validCertifiedRef(ref *BatchInfo) bool {
	if ref == nil || len(ref.Digest) == 0 || ref.Count() <= 0 {
		return false
	}
	seen := make(map[int]struct{}, len(ref.CertifiedBy))
	for _, id := range ref.CertifiedBy {
		if id < 0 || id >= w.n {
			return false
		}
		seen[id] = struct{}{}
	}
	return len(seen) >= w.certificationThreshold()
}

func (w *Worker) recordLocalBatchFirstSendStart(batch *Batch, sendStartUnixNano int64) {
	if batch == nil || sendStartUnixNano <= 0 {
		return
	}
	batch.EnsureMetadata()
	key := batch.Digest.String()
	if key == "" {
		return
	}
	w.batchLock.Lock()
	if _, exists := w.localBatchFirstSendStart[key]; !exists {
		w.localBatchFirstSendStart[key] = sendStartUnixNano
	}
	w.batchLock.Unlock()
}

func (w *Worker) markLocalBatchCertified(batch *Batch, certifiedBy []int, sendStartUnixNano int64, certifiedUnixNano int64) {
	if batch == nil {
		return
	}
	batch.EnsureMetadata()
	batch.WorkerSendStartUnixNano = sendStartUnixNano
	batch.WorkerCertifiedUnixNano = certifiedUnixNano
	ref := &BatchInfo{
		FromID:                  batch.FromID,
		IndexFrom:               batch.IndexFrom,
		IndexTo:                 batch.IndexTo,
		AvgArriveTime:           batch.AvgArriveTime,
		Digest:                  append(hashTools.Hash(nil), batch.Digest...),
		TxCount:                 batch.TxCount,
		CertifiedBy:             append([]int(nil), certifiedBy...),
		WorkerSendStartUnixNano: sendStartUnixNano,
		WorkerCertifiedUnixNano: certifiedUnixNano,
	}

	w.batchLock.Lock()
	key := ref.DigestKey()
	if _, exists := w.localBatchFirstSendStart[key]; !exists && sendStartUnixNano > 0 {
		w.localBatchFirstSendStart[key] = sendStartUnixNano
	}
	if _, exists := w.localCertifiedRefs[key]; !exists {
		w.localCertifiedOrder = append(w.localCertifiedOrder, key)
	}
	w.localCertifiedRefs[key] = ref
	w.markCertifiedRefInactiveDelayStartedLocked(key, certifiedUnixNano)
	w.batchLock.Unlock()
}

func (w *Worker) certifyLocalBatch(batch *Batch) {
	if batch == nil || batch.Count() == 0 || w.network == nil {
		return
	}
	wire := newBatchWireMessage(batch)
	payload := serialize.Serialize(wire)
	threshold := w.certificationThreshold()
	for w.context.Err() == nil {
		acks := map[int]struct{}{w.id: {}}
		sendStartUnixNano := time.Now().UnixNano()
		w.recordLocalBatchFirstSendStart(batch, sendStartUnixNano)
		accept := func(reply []byte) bool {
			if len(reply) == 0 {
				return false
			}
			ack, err := serialize.Parse[BatchAck](reply)
			if err != nil {
				return false
			}
			if !ack.Digest.Equal(batch.Digest) {
				return false
			}
			acks[ack.FromID] = struct{}{}
			return true
		}
		remoteNeeded := threshold - len(acks)
		if remoteNeeded > 0 {
			_, _ = w.network.BroadcastWithReplyQuorum(w.context, payload, remoteNeeded, accept)
		}
		if len(acks) >= threshold {
			certifiedBy := make([]int, 0, len(acks))
			for id := range acks {
				certifiedBy = append(certifiedBy, id)
			}
			slices.Sort(certifiedBy)
			w.markLocalBatchCertified(batch, certifiedBy, sendStartUnixNano, time.Now().UnixNano())
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func (w *Worker) arriveAndBroadcast() {
	for w.context.Err() == nil {
		batch := w.arriveBatch()
		if batch == nil || batch.Count() == 0 {
			continue
		}
		w.batchLock.Lock()
		w.storeBatchLocked(batch)
		w.batchLock.Unlock()
		go w.certifyLocalBatch(batch)
	}
}

func (w *Worker) receive() {
	for w.context.Err() == nil {
		data, replyCh, err := w.network.Receive(w.context)
		if err != nil {
			if w.context.Err() != nil {
				return
			}
			if w.logLevel >= 1 {
				w.log.Printf("[Warn] Worker: failed to receive batch: %v", err)
			}
			continue
		}
		if len(data) == 0 {
			continue
		}
		msg, err := parseWorkerWireMessage(data)
		if err != nil {
			if replyCh != nil {
				replyCh <- nil
			}
			if w.logLevel >= 1 {
				w.log.Printf("[Warn] Worker: failed to parse received worker message: %v", err)
			}
			continue
		}
		switch msg.Type {
		case workerWireTypeBatch:
			w.handleReceivedBatch(msg.Batch, replyCh)
		case workerWireTypeFetchReq:
			w.handleFetchReq(msg.Digest, replyCh)
		default:
			if replyCh != nil {
				replyCh <- nil
			}
		}
	}
}

func (w *Worker) handleReceivedBatch(batch *Batch, replyCh chan []byte) {
	if batch == nil {
		if replyCh != nil {
			replyCh <- nil
		}
		return
	}
	batch.EnsureMetadata()
	w.batchLock.Lock()
	w.storeBatchLocked(batch)
	w.batchLock.Unlock()
	w.notifyBatchFetched(batch.Digest.String())
	if replyCh != nil {
		replyCh <- serialize.Serialize(&BatchAck{
			Digest: append(hashTools.Hash(nil), batch.Digest...),
			FromID: w.id,
		})
	}
	w.retryObservedProposals()
	w.retryPendingProposals()
}

func (w *Worker) handleFetchReq(digest hashTools.Hash, replyCh chan []byte) {
	if replyCh == nil {
		return
	}
	if len(digest) == 0 {
		replyCh <- nil
		return
	}
	w.batchLock.Lock()
	batch, ok := w.batchStore[digest.String()]
	w.batchLock.Unlock()
	if !ok || batch == nil {
		replyCh <- nil
		return
	}
	replyCh <- serialize.Serialize(newFetchRespWireMessage(batch))
}

func (w *Worker) missingRefsLocked(envelope *ProposalEnvelope) []*BatchInfo {
	missing := make([]*BatchInfo, 0)
	for _, ref := range envelope.BatchRefs {
		if ref != nil {
			if _, committed := w.committedDigests[ref.DigestKey()]; committed {
				continue
			}
		}
		if _, ok := w.resolveWorkerBatchLocked(ref); ok {
			continue
		}
		missing = append(missing, cloneBatchInfo(ref))
	}
	return missing
}

func (w *Worker) retryObservedProposals() {
	w.batchLock.Lock()
	for key, observed := range w.observedProposals {
		if observed == nil || observed.Envelope == nil {
			delete(w.observedProposals, key)
			continue
		}
		if len(w.missingRefsLocked(observed.Envelope)) == 0 {
			delete(w.observedProposals, key)
		}
	}
	w.batchLock.Unlock()
}

func (w *Worker) ObserveProposal(data []byte) {
	envelope, err := parseProposalEnvelope(data)
	if err != nil || envelope == nil {
		return
	}
	proposalHash := hashTools.Sha256(data)
	missing := make([]*BatchInfo, 0)

	w.batchLock.Lock()
	missing = w.missingRefsLocked(envelope)
	if len(missing) == 0 {
		delete(w.observedProposals, proposalHash.String())
	} else {
		w.observedProposals[proposalHash.String()] = &observedProposal{
			Envelope: envelope,
		}
	}
	w.batchLock.Unlock()

	if len(missing) == 0 {
		return
	}
	for _, ref := range missing {
		w.ensureBatchFetch(ref)
	}
}

func (w *Worker) collectExceptBatchKeys(excepts [][]byte) map[string]struct{} {
	keys := make(map[string]struct{})
	for _, except := range excepts {
		envelope, err := parseProposalEnvelope(except)
		if err != nil || envelope == nil {
			continue
		}
		for _, ref := range envelope.BatchRefs {
			if ref == nil {
				continue
			}
			keys[ref.DigestKey()] = struct{}{}
		}
	}
	return keys
}

func cloneBatchInfo(info *BatchInfo) *BatchInfo {
	if info == nil {
		return nil
	}
	return &BatchInfo{
		FromID:                  info.FromID,
		IndexFrom:               info.IndexFrom,
		IndexTo:                 info.IndexTo,
		AvgArriveTime:           info.AvgArriveTime,
		Digest:                  append(hashTools.Hash(nil), info.Digest...),
		TxCount:                 info.TxCount,
		CertifiedBy:             append([]int(nil), info.CertifiedBy...),
		WorkerSendStartUnixNano: info.WorkerSendStartUnixNano,
		WorkerCertifiedUnixNano: info.WorkerCertifiedUnixNano,
		LatencyAdjustmentNs:     info.LatencyAdjustmentNs,
	}
}

func sortBatchRefs(refs []*BatchInfo) {
	sort.Slice(refs, func(i, j int) bool {
		a, b := refs[i], refs[j]
		if a.FromID != b.FromID {
			return a.FromID < b.FromID
		}
		if a.IndexFrom != b.IndexFrom {
			return a.IndexFrom < b.IndexFrom
		}
		if a.IndexTo != b.IndexTo {
			return a.IndexTo < b.IndexTo
		}
		return a.DigestKey() < b.DigestKey()
	})
}

func (w *Worker) ProposeBatchInfo(excepts [][]byte) []byte {
	exceptKeys := w.collectExceptBatchKeys(excepts)
	createdAt := time.Now().UnixNano()

	w.batchLock.Lock()
	refs := make([]*BatchInfo, 0)
	for _, key := range w.localCertifiedOrder {
		ref, exists := w.localCertifiedRefs[key]
		if !exists {
			continue
		}
		if _, committed := w.committedDigests[key]; committed {
			continue
		}
		if _, excluded := exceptKeys[key]; excluded {
			continue
		}
		w.finalizeCertifiedRefLatencyAdjustmentForProposalLocked(key, ref, createdAt)
		refs = append(refs, cloneBatchInfo(ref))
	}
	envelope := newWorkerProposalEnvelope(w.id, w.vertexSeq, createdAt, refs)
	w.vertexSeq++
	w.batchLock.Unlock()

	return serialize.Serialize(envelope)
}

func (w *Worker) resolveWorkerBatchLocked(ref *BatchInfo) (*Batch, bool) {
	if ref == nil {
		return nil, false
	}
	if len(ref.Digest) > 0 {
		batch, ok := w.batchStore[ref.Digest.String()]
		return batch, ok
	}
	batch, ok := w.legacyBatchStore[legacyBatchKey(ref.FromID, ref.IndexFrom, ref.IndexTo)]
	return batch, ok
}

func (w *Worker) queuePendingProposalLocked(key string, data []byte, envelope *ProposalEnvelope, commitAtAbs int64, commitAtRel float64, commitView int) {
	if _, done := w.processedProposals[key]; done {
		return
	}
	if _, pending := w.pendingProposals[key]; pending {
		return
	}
	w.pendingProposals[key] = &pendingProposal{
		Data:        append([]byte(nil), data...),
		Envelope:    envelope,
		CommitAtAbs: commitAtAbs,
		CommitAtRel: commitAtRel,
		CommitView:  commitView,
	}
}

func (w *Worker) latencyAdjustmentFromRef(ref *BatchInfo) int64 {
	if !w.angelfishLatencyAccounting || ref == nil || ref.LatencyAdjustmentNs <= 0 {
		return 0
	}
	return ref.LatencyAdjustmentNs
}

func (w *Worker) processResolvedProposal(key string, envelope *ProposalEnvelope, batches []*Batch, refs []*BatchInfo, commitAtAbs int64, commitAtRel float64, commitView int, orderedSeq ...uint64) {
	createdAtAbs := envelope.CreatedAtUnixNano
	if createdAtAbs == 0 {
		createdAtAbs = commitAtAbs
	}

	w.batchLock.Lock()
	if _, done := w.processedProposals[key]; done {
		w.batchLock.Unlock()
		return
	}
	w.processedProposals[key] = struct{}{}
	delete(w.pendingProposals, key)
	w.maybeStartTimedStatsLocked(commitView, commitAtAbs, commitAtRel)
	if w.shouldCountCommitLocked(commitAtAbs) {
		consensusLatency := float64(commitAtAbs - createdAtAbs)
		if consensusLatency < 0 {
			consensusLatency = 0
		}
		w.vertexConsensusLatencyCount++
		w.totalVertexConsensusLatency += consensusLatency
	}

	for idx, batch := range batches {
		if batch == nil {
			continue
		}
		batch.EnsureMetadata()
		digestKey := batch.Digest.String()
		if digestKey != "" {
			if _, committed := w.committedDigests[digestKey]; committed {
				if w.logLevel > 3 {
					w.log.Printf("[DEBUG] Worker: skipped duplicate committed batch digest %s", digestKey)
				}
				continue
			}
			w.committedDigests[digestKey] = struct{}{}
			delete(w.localCertifiedRefs, digestKey)
			delete(w.localBatchFirstSendStart, digestKey)
			delete(w.certifiedRefInactiveDelayStart, digestKey)
			delete(w.certifiedRefInactiveDelayAccum, digestKey)
			delete(w.certifiedRefInactiveDelayCarried, digestKey)
			if w.logLevel > 3 {
				w.log.Printf("[DEBUG] Worker: committed batch digest %s removed from certified pools", digestKey)
			}
		}
		for txIndex, tx := range batch.Transactions {
			txInfo := w.parseTransaction(tx)
			if len(orderedSeq) != 0 {
				keyTx := transactionKey{ID: txInfo.ID, Index: txInfo.Index}
				position := orderedTxPosition{orderedSeq[0], idx, txIndex}
				if owner, exists := w.orderedTxOwners[keyTx]; exists && owner != position {
					continue
				}
				w.orderedTxOwners[keyTx] = position
			}
			if txInfo.ID != w.id {
				continue
			}
			if !w.shouldCountTransactionLocked(txInfo, commitAtAbs) {
				continue
			}
			keyTx := transactionKey{ID: txInfo.ID, Index: txInfo.Index}
			if _, exists := w.committedTx[keyTx]; exists {
				continue
			}
			var ref *BatchInfo
			if idx < len(refs) {
				ref = refs[idx]
			}
			effectiveArriveTime := txInfo.ArriveTime + float64(w.latencyAdjustmentFromRef(ref))
			w.committedTx[keyTx] = struct{}{}
			w.commitedNum++
			e2eLatency := commitAtRel - effectiveArriveTime
			if e2eLatency < 0 {
				e2eLatency = 0
			}
			w.totalLatency += e2eLatency
		}
	}

	shouldOutput := w.shouldOutputLocked(commitAtAbs)
	w.batchLock.Unlock()

	if shouldOutput {
		w.doOutput()
	}
}

func (w *Worker) retryPendingProposals() {
	w.kickOrderedCommitDrain()
	for _, pending := range w.readyPendingProposals() {
		w.resolveCommittedProposalAtTimes(pending.Data, pending.CommitAtAbs, pending.CommitAtRel, pending.CommitView, true)
	}
}

func (w *Worker) readyPendingProposals() []*pendingProposal {
	ready := make([]*pendingProposal, 0)

	w.batchLock.Lock()
	for _, pending := range w.pendingProposals {
		if pending.OrderedSeq != 0 {
			continue
		}
		allReady := true
		for _, ref := range pending.Envelope.BatchRefs {
			if ref != nil {
				if _, committed := w.committedDigests[ref.DigestKey()]; committed {
					continue
				}
			}
			if _, ok := w.resolveWorkerBatchLocked(ref); !ok {
				allReady = false
				break
			}
		}
		if allReady {
			ready = append(ready, pending)
		}
	}
	w.batchLock.Unlock()

	// Preserve the first commit timestamp across duplicate callbacks.
	return ready
}

func (w *Worker) commitProposalAt(data []byte, commitTime time.Time, commitView int) {
	w.commitProposalAtResolved(data, commitTime, commitView)
}

func (w *Worker) commitProposalAtResolved(data []byte, commitTime time.Time, commitView int) {
	w.commitProposalAtTimes(data, commitTime.UnixNano(), float64(commitTime.Sub(w.startTime).Nanoseconds()), commitView)
}

func (w *Worker) commitProposalAtTimes(data []byte, commitAtAbs int64, commitAtRel float64, commitView int) {
	w.resolveCommittedProposalAtTimes(data, commitAtAbs, commitAtRel, commitView, false)
}

func (w *Worker) resolveCommittedProposalAtTimes(data []byte, commitAtAbs int64, commitAtRel float64, commitView int, resolvingPending bool) {
	envelope, err := parseProposalEnvelope(data)
	if err != nil {
		if w.logLevel >= 1 {
			w.log.Printf("[Warn] Worker: failed to parse committed proposal: %v", err)
		}
		return
	}
	proposalHashKey := hashTools.Sha256(data).String()

	batches := make([]*Batch, 0, len(envelope.BatchRefs))
	refs := make([]*BatchInfo, 0, len(envelope.BatchRefs))
	missing := false
	w.batchLock.Lock()
	if _, done := w.processedProposals[proposalHashKey]; done {
		w.batchLock.Unlock()
		return
	}
	if _, pending := w.pendingProposals[proposalHashKey]; pending && !resolvingPending {
		w.batchLock.Unlock()
		return
	}
	for _, ref := range envelope.BatchRefs {
		if ref != nil {
			if _, committed := w.committedDigests[ref.DigestKey()]; committed {
				continue
			}
		}
		batch, ok := w.resolveWorkerBatchLocked(ref)
		if !ok {
			missing = true
			break
		}
		batches = append(batches, batch)
		refs = append(refs, cloneBatchInfo(ref))
	}
	if missing {
		w.queuePendingProposalLocked(proposalHashKey, data, envelope, commitAtAbs, commitAtRel, commitView)
		missingRefs := w.missingRefsLocked(envelope)
		w.batchLock.Unlock()
		for _, ref := range missingRefs {
			w.ensureBatchFetch(ref)
		}
		return
	}
	w.batchLock.Unlock()
	w.processResolvedProposal(proposalHashKey, envelope, batches, refs, commitAtAbs, commitAtRel, commitView)
}

func (w *Worker) CommitVertexWithInfo(data []byte, view int, protocol, vertex string) {
	w.CommitVertexWithInfoAt(data, view, protocol, vertex, time.Now())
}

// CommitVertexWithInfoAt keeps the graph's decision time through batch recovery.
func (w *Worker) CommitVertexWithInfoAt(data []byte, view int, protocol, vertex string, commitTime time.Time) {
	w.commitProposalAt(data, commitTime, view)
}
