package dag

import (
	"encoding/json"
	"log"
	"math/rand"
	"sync"
	"time"

	"clownfish/src/consensus/component"
	thressign "clownfish/src/utils/thresSign"
)

const (
	CL_PROPOSE TYPE = iota
	CL_PROPOSESENT
	CL_TIMEOUT // kept for compatibility with existing logs/state values
	CL_TIMEOUTSENT
	CL_NOVOTE
	CL_NOVOTESENT
	CL_LastType
)

type MultiLeaderClownfishState struct {
	view     int
	cl_state TYPE
}

func NewMultiLeaderClownfishState(v int, state TYPE) *MultiLeaderClownfishState {
	return &MultiLeaderClownfishState{
		view:     v,
		cl_state: state,
	}
}

type cbcProgress struct {
	FirstMessageReceived bool
	ConseunsusDone       bool
	DataFetchingDone     bool
}

type fastVoteJump struct {
	next     *MultiLeaderClownfishState
	deadline time.Time
	progress chan struct{}
}

type MultiLeaderClownfish struct {
	DAGBase
	network  *network
	proposal component.Proposal

	stateLock    sync.RWMutex
	state        *MultiLeaderClownfishState
	timeout      time.Duration
	tauPrime     time.Duration
	proceedChan  chan struct{}
	pendingJump  *fastVoteJump
	proposedView int
	fetchLock    sync.Mutex
	fetchStarted map[string]bool

	cjStrategy *CommitAndJumpMultiLeaderClownfish
}

func NewMultiLeaderClownfish(n, f int, timeout time.Duration, network *component.Network, database component.Database, proposal component.Proposal, thresSign *thressign.ThresSignContext, logger *log.Logger, logLevel int) *MultiLeaderClownfish {
	ldb := NewDatabaseWithLock(database)
	observer := getProposalObserver(proposal)
	dagBase := NewDAGBase(n, f, thresSign, ldb, observer, logger, logLevel)

	ctx := &MultiLeaderClownfish{
		DAGBase: *dagBase,

		network:  nil,
		proposal: proposal,

		stateLock:    sync.RWMutex{},
		state:        NewMultiLeaderClownfishState(1, CL_PROPOSE),
		timeout:      timeout,
		tauPrime:     time.Second,
		proceedChan:  make(chan struct{}, 1),
		fetchLock:    sync.Mutex{},
		fetchStarted: make(map[string]bool),

		cjStrategy: NewCommitAndJumpMultiLeaderClownfish(n, f, network.I(), ldb, thresSign, dagBase.certStore, logger, logLevel),
	}
	ctx.network = newNetwork(network, ctx.DAGBase)
	return ctx
}

// SetBalancedBroadcast enables coding for the main leader only, before Start.
func (dag *MultiLeaderClownfish) SetBalancedBroadcast(enabled bool) *MultiLeaderClownfish {
	dag.balancedBroadcast = enabled
	if dag.network != nil {
		dag.network.context.balancedBroadcast = enabled
	}
	return dag
}

func (dag *MultiLeaderClownfish) SetFastVoteTimeout(timeout time.Duration) *MultiLeaderClownfish {
	if timeout > 0 {
		dag.stateLock.Lock()
		dag.tauPrime = timeout
		dag.stateLock.Unlock()
	}
	return dag
}

func (dag *MultiLeaderClownfish) SetLeaderSelectionMode(mode string) *MultiLeaderClownfish {
	dag.leaderSelection = component.NormalizeLeaderSelectionMode(mode)
	if dag.cjStrategy != nil {
		dag.cjStrategy.SetLeaderSelectionMode(dag.leaderSelection)
	}
	if dag.network != nil {
		dag.network.context.leaderSelection = dag.leaderSelection
	}
	return dag
}

func (dag *MultiLeaderClownfish) SetMultiLeaderCount(count int) *MultiLeaderClownfish {
	dag.multiLeaderCount = count
	if dag.cjStrategy != nil {
		dag.cjStrategy.SetMultiLeaderCount(count)
	}
	if dag.network != nil {
		dag.network.context.multiLeaderCount = count
	}
	return dag
}

func (dag *MultiLeaderClownfish) ensurePayloadFetch(name string, proposer int) {
	dag.fetchLock.Lock()
	if dag.fetchStarted[name] {
		dag.fetchLock.Unlock()
		return
	}
	dag.fetchStarted[name] = true
	dag.fetchLock.Unlock()
	go dag.fetchPayloadLoop(name, proposer)
}

func (dag *MultiLeaderClownfish) getFetchCandidates(name string, tried map[int]bool) []int {
	handler, ok := dag.network.getCBCHandler(name)
	if !ok {
		return nil
	}
	seen := make(map[int]bool)
	candidates := handler.GetFetchCandidates()
	filtered := make([]int, 0, dag.n)
	for _, id := range candidates {
		if id == dag.network.I() || tried[id] {
			continue
		}
		seen[id] = true
		filtered = append(filtered, id)
	}
	if len(filtered) == 0 {
		for id := 0; id < dag.n; id++ {
			if id == dag.network.I() || tried[id] || seen[id] {
				continue
			}
			filtered = append(filtered, id)
		}
	}
	r := rand.New(rand.NewSource(time.Now().UnixNano() + int64(dag.network.I())))
	r.Shuffle(len(filtered), func(i, j int) {
		filtered[i], filtered[j] = filtered[j], filtered[i]
	})
	return filtered
}

func (dag *MultiLeaderClownfish) fetchPayloadLoop(name string, proposer int) {
	tried := make(map[int]bool)
	if proposer != dag.network.I() {
		if err := dag.network.requestPayload(name, proposer); err == nil {
			tried[proposer] = true
		}
	}
	ticker := time.NewTicker(300 * time.Millisecond)
	defer ticker.Stop()
	randomPhase := false
	for {
		handler, ok := dag.network.getCBCHandler(name)
		if !ok || !handler.NeedsFetch() {
			return
		}
		<-ticker.C
		handler, ok = dag.network.getCBCHandler(name)
		if !ok || !handler.NeedsFetch() {
			return
		}
		limit := 1
		if !randomPhase {
			limit = 3
			randomPhase = true
		}
		candidates := dag.getFetchCandidates(name, tried)
		if len(candidates) == 0 {
			if len(tried) >= dag.n-1 {
				tried = make(map[int]bool)
			}
			continue
		}
		if limit > len(candidates) {
			limit = len(candidates)
		}
		for _, id := range candidates[:limit] {
			if err := dag.network.requestPayload(name, id); err == nil {
				tried[id] = true
			}
		}
	}
}

func (dag *MultiLeaderClownfish) SendProceedSignal() {
	select {
	case dag.proceedChan <- struct{}{}:
	default:
	}
}

func (dag *MultiLeaderClownfish) addCBCProgress(name string, proposer int, handler MsgHandler) {
	cbc, ok := handler.(*CBCHandler)
	if !ok {
		if dag.logLevel > 0 {
			dag.log.Println("[ERROR] expected CBC handler for", name)
		}
		return
	}
	progress := &cbcProgress{}
	jsonStr := cbc.GetState()
	if err := json.Unmarshal([]byte(jsonStr), progress); err != nil {
		return
	}
	node, ok := cbc.GetNode()
	if ok && progress.FirstMessageReceived {
		if err := dag.cjStrategy.AddFirstMsgVote(name, nil, node); err != nil && dag.logLevel > 0 {
			dag.log.Println("[ERROR] AddFirstMsgVote failed", name, err)
		}
	}
	if cbc.NeedsFetch() {
		dag.ensurePayloadFetch(name, proposer)
	}
	if !ok || !progress.ConseunsusDone || !progress.DataFetchingDone {
		return
	}
	nodeQC, qcOK := cbc.GetNodeQC()
	if !qcOK || nodeQC == nil {
		if dag.logLevel > 0 {
			dag.log.Println("[ERROR] missing CBC QC for delivered node", name)
		}
		return
	}
	_, err := dag.cjStrategy.AddNode(name, nil, node, nodeQC)

	if err != nil {
		if dag.logLevel > 0 {
			dag.log.Println("[ERROR] AddNode failed", name, err)
		}
		return
	}
}

func (dag *MultiLeaderClownfish) CountDoneCBC() int {
	for {
		name := <-dag.cbcChannel
		metaName, view, proposer, _ := ExtractName(name)

		if dag.logLevel > 4 {
			dag.log.Println("[DEBUG] CountDoneCBC get", name)
		}

		dag.network.cond.L.Lock()
		handler := dag.network.handlers[name]
		dag.network.cond.L.Unlock()

		switch metaName {
		case "cbc":
			dag.addCBCProgress(name, proposer, handler)
		case "novote":
			if nvc := handler.(*NOVOTEHandler).GetNVC(); nvc != nil {
				dag.cjStrategy.AddNVC(view, nvc)
			}
		case "fastvote":
			if fv := handler.(*FASTVOTEHandler).GetFastVote(); fv != nil {
				dag.cjStrategy.AddFastVote(fv)
			}
		}

		for v := view - 1; v <= view; v++ {
			if commitLeaders := dag.cjStrategy.CanCommitLeaders(v); len(commitLeaders) > 0 {
				dag.cjStrategy.CommitLeaderPrefix(commitLeaders, dag.proposal)
			}
		}

		dag.recheckAdvance()
	}
}

func (dag *MultiLeaderClownfish) Start() {
	dag.network.Start()
	go dag.main()
	go dag.CountDoneCBC()
	dag.SendProceedSignal()
	if dag.logLevel > 2 {
		dag.log.Println("[INFO] DAG started")
	}
}

func (dag *MultiLeaderClownfish) GetCurState() *MultiLeaderClownfishState {
	dag.stateLock.RLock()
	defer dag.stateLock.RUnlock()
	return dag.state
}

func (dag *MultiLeaderClownfish) proposeNode(view int) bool {
	dag.stateLock.Lock()
	defer dag.stateLock.Unlock()
	if dag.pendingJump != nil || dag.state.view != view || dag.state.cl_state != CL_PROPOSE {
		return false
	}
	self := dag.network.I()
	if self == dag.cjStrategy.GetAnchor(view) && view > 1 && !dag.cjStrategy.HasEnoughDeliveredNodes(view-1, dag.n-dag.f) {
		return false
	}
	node := dag.cjStrategy.BuildNode(view, self, dag.proposal.Generate())
	if !dag.network.propose(view, node) {
		return false
	}
	dag.proposedView = view
	dag.state = NewMultiLeaderClownfishState(view, CL_PROPOSESENT)

	if dag.logLevel > 3 {
		dag.log.Println("[INFO] Replica", self, "proposed in view", view)
	}
	return true
}

func (dag *MultiLeaderClownfish) proposeNovote(view int) {
	dag.stateLock.Lock()
	defer dag.stateLock.Unlock()
	if dag.pendingJump != nil || dag.state.view != view || dag.state.cl_state != CL_NOVOTE {
		return
	}
	dag.state = NewMultiLeaderClownfishState(view, CL_NOVOTESENT)
	if !dag.cjStrategy.tryMarkNoVoteSent(view) {
		return
	}
	dag.network.novote(view)

	if dag.logLevel > 3 {
		dag.log.Println("[INFO] Broadcast NOVOTE in view", view)
	}
}

func (dag *MultiLeaderClownfish) recheckAdvance() {
	dag.stateLock.Lock()
	defer dag.stateLock.Unlock()
	if jump := dag.pendingJump; jump != nil {
		select {
		case jump.progress <- struct{}{}:
		default:
		}
		return
	}
	dag.recheckAdvanceLocked()
}

func (dag *MultiLeaderClownfish) recheckAdvanceLocked() {
	advance, next, start, end := dag.cjStrategy.CanAdvance(dag.state)
	if !advance {
		if dag.state.cl_state == CL_PROPOSE {
			dag.SendProceedSignal()
		}
		return
	}
	if start == 0 || start > end {
		dag.state = next
		dag.SendProceedSignal()
		return
	}
	if dag.state.view >= 2 && dag.proposedView != dag.state.view {
		start = dag.state.view
	}
	jump := &fastVoteJump{
		next:     next,
		deadline: time.Now().Add(dag.tauPrime),
		progress: make(chan struct{}, 1),
	}
	dag.pendingJump = jump
	// Leave CBC admission running while waiting for the skipped-round leaders.
	go dag.finishFastVoteJump(jump, start, end)
}

func (dag *MultiLeaderClownfish) finishFastVoteJump(jump *fastVoteJump, start, end int) {
	pending := make([]int, 0, end-start+1)
	for round := start; round <= end; round++ {
		pending = append(pending, round)
	}
	var timer *time.Timer
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
wait:
	for {
		unresolved := pending[:0]
		for _, round := range pending {
			if !dag.cjStrategy.resolveFastVote(round, jump.deadline, func(leader int) {
				dag.network.fastvote(round, NewFastVote(round, dag.network.I(), leader), jump.deadline)
			}) {
				unresolved = append(unresolved, round)
			}
		}
		pending = unresolved
		if len(pending) == 0 || !time.Now().Before(jump.deadline) {
			break
		}
		if timer == nil {
			timer = time.NewTimer(time.Until(jump.deadline))
		}
		select {
		case <-jump.progress:
		case <-timer.C:
			break wait
		}
	}

	dag.stateLock.Lock()
	defer dag.stateLock.Unlock()
	if dag.pendingJump != jump {
		return
	}
	dag.pendingJump = nil
	dag.state = jump.next
	// Recheck evidence received while the proposal loop slept.
	dag.recheckAdvanceLocked()
}

func (dag *MultiLeaderClownfish) SetState(view int, clState TYPE) {
	dag.stateLock.Lock()
	defer dag.stateLock.Unlock()
	if dag.pendingJump == nil && (view > dag.state.view || (view == dag.state.view && clState > dag.state.cl_state)) {
		dag.state = NewMultiLeaderClownfishState(view, clState)
	}
}

func (dag *MultiLeaderClownfish) main() {
	var timer *time.Timer
	var timerC <-chan time.Time
	timerView := 0
	for {
		select {
		case <-dag.proceedChan:
			state := dag.GetCurState()
			switch state.cl_state {
			case CL_PROPOSE:
				if dag.proposeNode(state.view) {
					if timer != nil {
						timer.Stop()
					}
					timer = time.NewTimer(dag.timeout)
					timerC = timer.C
					timerView = state.view
				}
			case CL_NOVOTE:
				dag.proposeNovote(state.view)
			}
		case <-timerC:
			timerC = nil
			dag.stateLock.Lock()
			if dag.pendingJump == nil && dag.state.view == timerView && dag.state.cl_state < CL_NOVOTE && !dag.cjStrategy.HasMainLeader(timerView) {
				dag.state = NewMultiLeaderClownfishState(timerView, CL_NOVOTE)
				dag.SendProceedSignal()
			}
			dag.stateLock.Unlock()
		}
	}
}
