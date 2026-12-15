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
	BS_PROPOSE TYPE = iota
	BS_PROPOSESENT
	BS_TIMEOUT_EXPIRED
	BS_LastType
)

type BullsharkState struct {
	view     int
	bs_state TYPE
}

type cbcProgress struct {
	FirstMessageReceived bool
	ConseunsusDone       bool
	DataFetchingDone     bool
}

func NewBullsharkState(v int, state TYPE) *BullsharkState {
	return &BullsharkState{
		view:     v,
		bs_state: state,
	}
}

type Bullshark struct {
	DAGBase
	network  *network
	proposal component.Proposal

	stateLock    sync.RWMutex // only for view
	state        *BullsharkState
	timeout      time.Duration
	proceedChan  chan struct{}
	fetchLock    sync.Mutex
	fetchStarted map[string]bool

	cjStrategy *CommitAndJumpBullshark
}

func NewBullshark(n, f int, timeout time.Duration, network *component.Network, database component.Database, proposal component.Proposal, thresSign *thressign.ThresSignContext, logger *log.Logger, logLevel int) *Bullshark {
	ldb := NewDatabaseWithLock(database)
	observer := getProposalObserver(proposal)
	dagBase := NewDAGBase(n, f, thresSign, ldb, observer, logger, logLevel)

	ctx := &Bullshark{
		DAGBase: *dagBase,

		network:  nil,
		proposal: proposal,

		stateLock:    sync.RWMutex{},
		state:        NewBullsharkState(1, BS_PROPOSE),
		timeout:      timeout,
		proceedChan:  make(chan struct{}),
		fetchLock:    sync.Mutex{},
		fetchStarted: make(map[string]bool),

		cjStrategy: NewCommitAndJumpBullshark(n, f, ldb, thresSign, dagBase.certStore, logger, logLevel),
	}
	ctx.network = newNetwork(network, ctx.DAGBase)
	return ctx
}

func (dag *Bullshark) SetLeaderSelectionMode(mode string) *Bullshark {
	dag.leaderSelection = component.NormalizeLeaderSelectionMode(mode)
	if dag.cjStrategy != nil {
		dag.cjStrategy.SetLeaderSelectionMode(dag.leaderSelection)
	}
	if dag.network != nil {
		dag.network.context.leaderSelection = dag.leaderSelection
	}
	return dag
}

func (dag *Bullshark) generateProposalPayload() []byte {
	return dag.proposal.Generate()
}

func (dag *Bullshark) ensurePayloadFetch(name string, proposer int) {
	dag.fetchLock.Lock()
	if dag.fetchStarted[name] {
		dag.fetchLock.Unlock()
		return
	}
	dag.fetchStarted[name] = true
	dag.fetchLock.Unlock()
	go dag.fetchPayloadLoop(name, proposer)
}

func (dag *Bullshark) getFetchCandidates(name string, tried map[int]bool) []int {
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

func (dag *Bullshark) fetchPayloadLoop(name string, proposer int) {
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

func (dag *Bullshark) SendProceedSignal() {
	dag.proceedChan <- struct{}{}
}

func (dag *Bullshark) addCBCProgress(name string, proposer int, handler MsgHandler) []string {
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

func (dag *Bullshark) CountDoneCBC() int {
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
		}

		for v := view - 1; v <= view; v++ {
			flagCanCommit, commitAnchor := dag.cjStrategy.CanCommit(v)
			if flagCanCommit {
				dag.cjStrategy.CommitAnchor(commitAnchor, dag.proposal)
			}
		}

		dag.stateLock.Lock()
		flagUpdate := false
		if len(updatedNodeName) > 0 {
			flagCanAdvance, newState := dag.cjStrategy.CanAdvance(dag.state)
			if dag.logLevel > 4 {
				dag.log.Println("[DEBUG] CanAdvance", flagCanAdvance, newState)
			}
			if flagCanAdvance {
				dag.state = newState
				flagUpdate = true
			}
		}
		if flagUpdate {
			go dag.SendProceedSignal()
		}

		dag.stateLock.Unlock()
	}
}

func (dag *Bullshark) Start() {
	dag.network.Start()
	go dag.main()
	go dag.CountDoneCBC()
	go dag.SendProceedSignal()
	if dag.logLevel > 2 {
		dag.log.Println("[INFO] DAG started")
	}
}

func (dag *Bullshark) GetCurState() *BullsharkState {
	dag.stateLock.RLock()
	defer dag.stateLock.RUnlock()
	return dag.state
}

func (dag *Bullshark) proposeNode() {
	view := dag.GetCurState().view
	strongEdge, weakEdge := dag.cjStrategy.GetNodeHead(view)
	cbcnode := newNodeBullshark(strongEdge, weakEdge, dag.generateProposalPayload())
	dag.network.propose(view, cbcnode)

	if dag.logLevel > 3 {
		dag.log.Println("[INFO] Leader", dag.network.I(), "proposed in view", view)
	}
}

func (dag *Bullshark) SetState(view int, bs_state TYPE) {
	dag.stateLock.Lock()
	dag.state = NewBullsharkState(view, bs_state)
	dag.stateLock.Unlock()
}

func (dag *Bullshark) main() {
	timer := time.NewTimer(dag.timeout)
	timer.Stop()
	for {
		select {
		case <-dag.proceedChan:
			state := dag.GetCurState()
			switch state.bs_state {
			case BS_PROPOSE:
				timer.Stop()
				timer = time.NewTimer(dag.timeout)
				dag.proposeNode()
				dag.SetState(state.view, BS_PROPOSESENT)
			}
		case <-timer.C:
			dag.stateLock.Lock()
			if dag.state.bs_state == BS_PROPOSESENT {
				dag.state.bs_state = BS_TIMEOUT_EXPIRED
			}
			if flagCanAdvance, newState := dag.cjStrategy.CanAdvance(dag.state); flagCanAdvance {
				dag.state = newState
				go dag.SendProceedSignal()
			}
			dag.stateLock.Unlock()
		}

	}
}
