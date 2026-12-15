package dag

import (
	"encoding/json"
	"log"
	"math/rand"
	"sort"
	"sync"
	"time"

	"clownfish/src/consensus/component"
	thressign "clownfish/src/utils/thresSign"
)

const (
	AF_PROPOSE TYPE = iota
	AF_PROPOSESENT
	AF_SUPPORT
	AF_SUPPORTSENT
	AF_TIMEOUT //timer trigger
	AF_TIMEOUTSENT
	AF_LastType
)

const angelfishActiveProposerLookahead = 1

type AngelfishState struct {
	view     int
	af_state TYPE
}

type cbcProgress struct {
	FirstMessageReceived bool
	ConseunsusDone       bool
	DataFetchingDone     bool
}

func NewAngelfishState(v int, state TYPE) *AngelfishState {
	return &AngelfishState{
		view:     v,
		af_state: state,
	}
}

type Angelfish struct {
	DAGBase
	network  *network
	proposal component.Proposal

	stateLock        sync.RWMutex // only for view
	state            *AngelfishState
	timeout          time.Duration
	uniformTimeout   bool
	proceedChan      chan struct{}
	fetchLock        sync.Mutex
	fetchStarted     map[string]bool
	timeoutLock      sync.RWMutex
	localTimeouts    map[int]bool
	supportCertLock  sync.Mutex
	vcBroadcasted    map[int]bool
	cvcBroadcasted   map[int]bool
	vcBuildInFlight  map[int]bool
	cvcBuildInFlight map[int]bool

	cjStrategy *CommitAndJumpAngelfish
}

func NewAngelfish(n, f int, timeout time.Duration, network *component.Network, database component.Database, proposal component.Proposal, thresSign *thressign.ThresSignContext, supportSign *thressign.ThresSignContext, logger *log.Logger, logLevel int) *Angelfish {
	ldb := NewDatabaseWithLock(database)
	observer := getProposalObserver(proposal)
	dagBase := NewDAGBase(n, f, thresSign, supportSign, ldb, observer, logger, logLevel)

	ctx := &Angelfish{
		DAGBase: *dagBase,

		network:  nil,
		proposal: proposal,

		stateLock:        sync.RWMutex{},
		state:            NewAngelfishState(1, AF_PROPOSE),
		timeout:          timeout,
		uniformTimeout:   false,
		proceedChan:      make(chan struct{}),
		fetchLock:        sync.Mutex{},
		fetchStarted:     make(map[string]bool),
		timeoutLock:      sync.RWMutex{},
		localTimeouts:    make(map[int]bool),
		supportCertLock:  sync.Mutex{},
		vcBroadcasted:    make(map[int]bool),
		cvcBroadcasted:   make(map[int]bool),
		vcBuildInFlight:  make(map[int]bool),
		cvcBuildInFlight: make(map[int]bool),

		cjStrategy: NewCommitAndJumpAngelfish(n, f, ldb, thresSign, dagBase.certStore, logger, logLevel),
	}
	ctx.network = newNetwork(network, ctx.DAGBase)
	return ctx
}

func (dag *Angelfish) SetUniformTimeout(enabled bool) *Angelfish {
	dag.uniformTimeout = enabled
	return dag
}

func (dag *Angelfish) SetLeaderSelectionMode(mode string) *Angelfish {
	dag.leaderSelection = component.NormalizeLeaderSelectionMode(mode)
	if dag.cjStrategy != nil {
		dag.cjStrategy.SetLeaderSelectionMode(dag.leaderSelection)
	}
	if dag.network != nil {
		dag.network.context.leaderSelection = dag.leaderSelection
	}
	return dag
}

func (dag *Angelfish) roundTimeout(view int) time.Duration {
	if dag.uniformTimeout || dag.cjStrategy == nil {
		return dag.timeout
	}
	return dag.cjStrategy.GetRoundTimeout(dag.timeout, view)
}

func (dag *Angelfish) activeProposersForView(view int) []int {
	return AngelfishActiveProposersForView(view, dag.n, dag.leaderSelection)
}

func (dag *Angelfish) updateActiveProposerInfo(view int) {
	controller, ok := dag.proposal.(component.AngelfishActiveProposerController)
	if !ok {
		return
	}
	targetView := view + angelfishActiveProposerLookahead
	controller.SetAngelfishActiveProposers(view, dag.activeProposersForView(targetView))
}

func (dag *Angelfish) generateProposalPayload(view int) []byte {
	return dag.proposal.Generate()
}

func (dag *Angelfish) ensurePayloadFetch(name string, proposer int) {
	dag.fetchLock.Lock()
	if dag.fetchStarted[name] {
		dag.fetchLock.Unlock()
		return
	}
	dag.fetchStarted[name] = true
	dag.fetchLock.Unlock()
	go dag.fetchPayloadLoop(name, proposer)
}

func (dag *Angelfish) getFetchCandidates(name string, tried map[int]bool) []int {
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

func (dag *Angelfish) fetchPayloadLoop(name string, proposer int) {
	attempts := 0
	countAttempt := func() {
		attempts++
	}

	tried := make(map[int]bool)
	if proposer != dag.network.I() {
		countAttempt()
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
			countAttempt()
			if err := dag.network.requestPayload(name, id); err == nil {
				tried[id] = true
			}
		}
	}
}

func (dag *Angelfish) SendProceedSignal() {
	dag.proceedChan <- struct{}{}
}

func (dag *Angelfish) onRoundAdvanced(view int) {
	dag.updateActiveProposerInfo(view)
	dag.maybeBroadcastVC(view - 1)
}

func (dag *Angelfish) getSupportHandler(view int) (*SupportHandler, bool) {
	name := GetSupportName(view)
	dag.network.cond.L.Lock()
	handler, ok := dag.network.handlers[name]
	if !ok {
		dag.network.handlers[name] = dag.DAGBase.GetMsgHandler(name, dag.network.I())
		handler = dag.network.handlers[name]
		ok = handler != nil
	}
	dag.network.cond.L.Unlock()
	if !ok {
		return nil, false
	}
	supportHandler, ok := handler.(*SupportHandler)
	return supportHandler, ok
}

func (dag *Angelfish) maybeBroadcastVC(round int) {
	if round <= 0 || dag.cjStrategy.DeliveredCount(round) >= dag.n-dag.f {
		return
	}
	dag.supportCertLock.Lock()
	if dag.vcBroadcasted[round] || dag.vcBuildInFlight[round] {
		dag.supportCertLock.Unlock()
		return
	}
	dag.vcBuildInFlight[round] = true
	dag.supportCertLock.Unlock()

	handler, ok := dag.getSupportHandler(round)
	if !ok {
		dag.supportCertLock.Lock()
		delete(dag.vcBuildInFlight, round)
		dag.supportCertLock.Unlock()
		return
	}
	go dag.buildAndBroadcastVC(round, handler)
}

func (dag *Angelfish) buildAndBroadcastVC(round int, handler *SupportHandler) {
	msgBytes, err := handler.BuildVC()

	if err != nil {
		dag.supportCertLock.Lock()
		delete(dag.vcBuildInFlight, round)
		dag.supportCertLock.Unlock()
		if dag.logLevel > 4 {
			dag.log.Println("[DEBUG] skip Angelfish VC broadcast for round", round, err)
		}
		return
	}
	dag.supportCertLock.Lock()
	delete(dag.vcBuildInFlight, round)
	if dag.vcBroadcasted[round] {
		dag.supportCertLock.Unlock()
		return
	}
	dag.vcBroadcasted[round] = true
	dag.supportCertLock.Unlock()

	dag.network.broadcastSupportCertificate(round, msgBytes)
	if dag.logLevel > 3 {
		dag.log.Println("[INFO] Broadcast Angelfish VC in view", round)
	}
}

func (dag *Angelfish) maybeBroadcastCVC(voteRound int) {
	if voteRound <= 1 {
		return
	}
	dag.supportCertLock.Lock()
	if dag.cvcBroadcasted[voteRound] || dag.cvcBuildInFlight[voteRound] {
		dag.supportCertLock.Unlock()
		return
	}
	dag.cvcBuildInFlight[voteRound] = true
	dag.supportCertLock.Unlock()

	handler, ok := dag.getSupportHandler(voteRound)
	if !ok {
		dag.supportCertLock.Lock()
		delete(dag.cvcBuildInFlight, voteRound)
		dag.supportCertLock.Unlock()
		return
	}
	go dag.buildAndBroadcastCVC(voteRound, handler)
}

func (dag *Angelfish) buildAndBroadcastCVC(voteRound int, handler *SupportHandler) {
	msgBytes, err := handler.BuildCVC()

	if err != nil {
		dag.supportCertLock.Lock()
		delete(dag.cvcBuildInFlight, voteRound)
		dag.supportCertLock.Unlock()
		if dag.logLevel > 4 {
			dag.log.Println("[DEBUG] skip Angelfish CVC broadcast for round", voteRound, err)
		}
		return
	}
	dag.supportCertLock.Lock()
	delete(dag.cvcBuildInFlight, voteRound)
	if dag.cvcBroadcasted[voteRound] {
		dag.supportCertLock.Unlock()
		return
	}
	dag.cvcBroadcasted[voteRound] = true
	dag.supportCertLock.Unlock()

	dag.network.broadcastSupportCertificate(voteRound, msgBytes)
	if dag.logLevel > 3 {
		dag.log.Println("[INFO] Broadcast Angelfish CVC in view", voteRound)
	}
}

func (dag *Angelfish) addCBCProgress(name string, proposer int, handler MsgHandler) []string {
	cbc, ok := handler.(*CBCHandler)
	if !ok {
		if dag.logLevel > 0 {
			dag.log.Println("[ERROR] expected CBC handler for", name)
		}
		return nil
	}
	progress := &cbcProgress{}
	jsonStr := cbc.GetState()
	if dag.logLevel > 4 {
		dag.log.Println("[DEBUG] CountDoneCBC get", jsonStr)
	}
	if err := json.Unmarshal([]byte(jsonStr), progress); err != nil {
		return nil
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
		return nil
	}
	nodeQC, qcOK := cbc.GetNodeQC()
	if !qcOK || nodeQC == nil {
		if dag.logLevel > 0 {
			dag.log.Println("[ERROR] missing CBC QC for delivered node", name)
		}
		return nil
	}
	updatedNodeName, err := dag.cjStrategy.AddNode(name, nil, node, nodeQC)

	if err != nil {
		if dag.logLevel > 0 {
			dag.log.Println("[ERROR] AddNode failed", name, err)
		}
		return nil
	}
	return updatedNodeName
}

func (dag *Angelfish) CountDoneCBC() int {
	for {
		name := <-dag.cbcChannel
		metaName, view, proposer, _ := ExtractName(name)
		var updatedNodeName []string

		if dag.logLevel > 4 {
			dag.log.Println("[DEBUG] CountDoneCBC get", name)
		}
		dag.network.cond.L.Lock()
		handler := dag.network.handlers[name]
		dag.network.cond.L.Unlock()

		switch metaName {
		case "cbc":
			updatedNodeName = dag.addCBCProgress(name, proposer, handler)

		case "timeout":
			tc := handler.(*TMOHandler).GetTC()
			dag.cjStrategy.AddTC(view, tc)

			updatedNodeName = append(updatedNodeName, name)

		case "novote":
			nvc := handler.(*NOVOTEHandler).GetNVC()
			dag.cjStrategy.AddNVC(view, nvc)

			updatedNodeName = append(updatedNodeName, name)

		case "support":
			supportHandler := handler.(*SupportHandler)
			updated := false
			for _, msg := range supportHandler.GetSupportMessages() {
				if dag.cjStrategy.AddSupport(msg) {
					updated = true
				}
			}
			if updated {
				updatedNodeName = append(updatedNodeName, name)
			}
		}

		commitRounds := map[int]bool{view - 1: true, view: true}
		for _, updated := range updatedNodeName {
			_, v, _, _ := ExtractName(updated)
			commitRounds[v-1] = true
			commitRounds[v] = true
		}
		orderedCommits := make([]int, 0, len(commitRounds))
		for v := range commitRounds {
			if v > 0 {
				orderedCommits = append(orderedCommits, v)
			}
		}
		sort.Ints(orderedCommits)
		for _, v := range orderedCommits {
			flagCanCommit, commitAnchor := dag.cjStrategy.CanCommit(v)
			if flagCanCommit {
				if dag.cjStrategy.CommitNeedsCVC(v) {
					dag.maybeBroadcastCVC(v + 1)
				}
				dag.cjStrategy.CommitAnchor(commitAnchor, dag.proposal)
			}
		}

		dag.stateLock.Lock()
		flagUpdate := false
		advancedViews := make(map[int]bool)
		for _, name := range updatedNodeName {
			_, view, _, _ := ExtractName(name)
			flagCanJump, newState := dag.cjStrategy.CanJump(view, dag.state)
			if dag.logLevel > 4 {
				dag.log.Println("[DEBUG] CanJump", flagCanJump, newState)
			}
			if flagCanJump {
				oldView := dag.state.view
				dag.state = newState
				flagUpdate = true
				if newState.view > oldView {
					advancedViews[newState.view] = true
				}
			}

		}
		if flagUpdate {
			go dag.SendProceedSignal()
		}

		dag.stateLock.Unlock()
		for advancedView := range advancedViews {
			dag.onRoundAdvanced(advancedView)
		}
	}
}

func (dag *Angelfish) Start() {
	dag.network.Start()
	dag.updateActiveProposerInfo(1)
	go dag.main()
	go dag.CountDoneCBC()
	go dag.SendProceedSignal()
	if dag.logLevel > 2 {
		dag.log.Println("[INFO] DAG started")
	}
}

func (dag *Angelfish) GetCurState() *AngelfishState {
	dag.stateLock.RLock()
	defer dag.stateLock.RUnlock()
	return dag.state
}

func (dag *Angelfish) proposeNode() {
	view := dag.GetCurState().view
	dag.updateActiveProposerInfo(view)
	strongEdge, weakEdge, tc, nvc := dag.cjStrategy.GetNodeHead(view)
	proposeNextRound := dag.shouldPropose(view + 1)
	cbcnode := newNodeAngelfish(strongEdge, weakEdge, tc, nvc, proposeNextRound, dag.generateProposalPayload(view))
	dag.network.propose(view, cbcnode)

	if dag.logLevel > 3 {
		dag.log.Println("[INFO] Node", dag.network.I(), "proposed in view", view)
	}
}

func (dag *Angelfish) shouldPropose(view int) bool {
	return AngelfishWillPropose(view, dag.network.I(), dag.n, dag.leaderSelection)
}

func (dag *Angelfish) markLocalTimeout(view int) {
	dag.timeoutLock.Lock()
	dag.localTimeouts[view] = true
	dag.timeoutLock.Unlock()
}

func (dag *Angelfish) hasLocalTimeout(view int) bool {
	dag.timeoutLock.RLock()
	defer dag.timeoutLock.RUnlock()
	return dag.localTimeouts[view]
}

func (dag *Angelfish) proposeTimeout() {
	view := dag.GetCurState().view
	dag.markLocalTimeout(view)
	dag.network.timeout(view)

	if dag.logLevel > 3 {
		dag.log.Println("[INFO] Broadcast Timeout in view", view)
	}
}

func (dag *Angelfish) supportVote(view int) bool {
	if view <= 1 || dag.hasLocalTimeout(view-1) {
		return false
	}
	return dag.cjStrategy.HasAnchor(view - 1)
}

func (dag *Angelfish) proposeSupport() {
	view := dag.GetCurState().view
	dag.updateActiveProposerInfo(view)
	vote := dag.supportVote(view)
	proposeNextRound := dag.shouldPropose(view + 1)
	dag.network.support(view, vote, proposeNextRound)

	if dag.logLevel > 3 {
		dag.log.Println("[INFO] Broadcast Angelfish support in view", view, "vote", vote, "proposeNextRound", proposeNextRound)
	}
}

func (dag *Angelfish) SetState(view int, af_state TYPE) {
	dag.stateLock.Lock()
	oldView := dag.state.view
	dag.state = NewAngelfishState(view, af_state)
	dag.stateLock.Unlock()
	if view > oldView {
		dag.onRoundAdvanced(view)
	}
}

func (dag *Angelfish) main() {
	timer := time.NewTimer(dag.timeout)
	timer.Stop()
	for {
		select {
		case <-dag.proceedChan:
			state := dag.GetCurState()
			dag.updateActiveProposerInfo(state.view)
			switch state.af_state {
			case AF_PROPOSE:
				timer.Stop()
				timer = time.NewTimer(dag.roundTimeout(state.view))
				if dag.shouldPropose(state.view) {
					dag.proposeNode()
					dag.SetState(state.view, AF_PROPOSESENT)
				} else {
					dag.proposeSupport()
					dag.SetState(state.view, AF_SUPPORTSENT)
				}
			case AF_SUPPORT:
				dag.proposeSupport()
				dag.SetState(state.view, AF_SUPPORTSENT)
			case AF_TIMEOUT:
				dag.proposeTimeout()
				dag.SetState(state.view, AF_TIMEOUTSENT)
			}
		case <-timer.C:
			dag.stateLock.Lock()
			if dag.state.af_state < AF_TIMEOUT {
				dag.state.af_state = AF_TIMEOUT
				go dag.SendProceedSignal()
			}
			dag.stateLock.Unlock()
		}

	}
}
