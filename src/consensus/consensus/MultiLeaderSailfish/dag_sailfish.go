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
	SF_PROPOSE TYPE = iota
	SF_PROPOSESENT
	SF_TIMEOUT //timer trigger
	SF_TIMEOUTSENT
	SF_NOVOTE //advance_round condition satisfied with tc
	SF_NOVOTESENT
	SF_LastType
)

type SailfishState struct {
	view     int
	sf_state TYPE
}

type cbcProgress struct {
	FirstMessageReceived bool
	ConseunsusDone       bool
	DataFetchingDone     bool
}

func NewSailfishState(v int, state TYPE) *SailfishState {
	return &SailfishState{
		view:     v,
		sf_state: state,
	}
}

type MultiLeaderSailfish struct {
	DAGBase
	network  *network
	proposal component.Proposal

	stateLock      sync.RWMutex // only for view
	state          *SailfishState
	timeout        time.Duration
	uniformTimeout bool
	proceedChan    chan struct{}
	fetchLock      sync.Mutex
	fetchStarted   map[string]bool

	cjStrategy *CommitAndJumpSailfish
}

func NewMultiLeaderSailfish(n, f int, timeout time.Duration, network *component.Network, database component.Database, proposal component.Proposal, thresSign *thressign.ThresSignContext, logger *log.Logger, logLevel int) *MultiLeaderSailfish {
	ldb := NewDatabaseWithLock(database)
	observer := getProposalObserver(proposal)
	dagBase := NewDAGBase(n, f, thresSign, ldb, observer, logger, logLevel)

	ctx := &MultiLeaderSailfish{
		DAGBase: *dagBase,

		network:  nil,
		proposal: proposal,

		stateLock:      sync.RWMutex{},
		state:          NewSailfishState(1, SF_PROPOSE),
		timeout:        timeout,
		uniformTimeout: false,
		proceedChan:    make(chan struct{}),
		fetchLock:      sync.Mutex{},
		fetchStarted:   make(map[string]bool),

		cjStrategy: NewCommitAndJumpSailfish(n, f, ldb, thresSign, dagBase.certStore, logger, logLevel),
	}
	ctx.network = newNetwork(network, ctx.DAGBase)
	return ctx
}

func (dag *MultiLeaderSailfish) SetUniformTimeout(enabled bool) *MultiLeaderSailfish {
	dag.uniformTimeout = enabled
	return dag
}

func (dag *MultiLeaderSailfish) SetLeaderSelectionMode(mode string) *MultiLeaderSailfish {
	dag.leaderSelection = component.NormalizeLeaderSelectionMode(mode)
	if dag.cjStrategy != nil {
		dag.cjStrategy.SetLeaderSelectionMode(dag.leaderSelection)
	}
	if dag.network != nil {
		dag.network.context.leaderSelection = dag.leaderSelection
	}
	return dag
}

func (dag *MultiLeaderSailfish) SetMultiLeaderCount(count int) *MultiLeaderSailfish {
	dag.multiLeaderCount = count
	if dag.cjStrategy != nil {
		dag.cjStrategy.SetMultiLeaderCount(count)
	}
	if dag.network != nil {
		dag.network.context.multiLeaderCount = count
	}
	return dag
}

func (dag *MultiLeaderSailfish) roundTimeout(view int) time.Duration {
	if dag.uniformTimeout || dag.cjStrategy == nil {
		return dag.timeout
	}
	return dag.cjStrategy.GetRoundTimeout(dag.timeout, view)
}

func (dag *MultiLeaderSailfish) ensurePayloadFetch(name string, proposer int) {
	dag.fetchLock.Lock()
	if dag.fetchStarted[name] {
		dag.fetchLock.Unlock()
		return
	}
	dag.fetchStarted[name] = true
	dag.fetchLock.Unlock()
	go dag.fetchPayloadLoop(name, proposer)
}

func (dag *MultiLeaderSailfish) getFetchCandidates(name string, tried map[int]bool) []int {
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

func (dag *MultiLeaderSailfish) fetchPayloadLoop(name string, proposer int) {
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

func (dag *MultiLeaderSailfish) SendProceedSignal() {
	dag.proceedChan <- struct{}{}
}

func (dag *MultiLeaderSailfish) addCBCProgress(name string, proposer int, handler MsgHandler) []string {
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

func (dag *MultiLeaderSailfish) CountDoneCBC() int {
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
			dag.cjStrategy.AddNVC(view, proposer, nvc)

			updatedNodeName = append(updatedNodeName, name)
		}

		for v := view - 1; v <= view; v++ {
			commitLeaders := dag.cjStrategy.CanCommitLeaders(v)
			if len(commitLeaders) > 0 {
				dag.cjStrategy.CommitLeaderPrefix(commitLeaders, dag.proposal)
			}
		}

		dag.stateLock.Lock()
		flagUpdate := false
		for _, name := range updatedNodeName {
			_, view, _, _ := ExtractName(name)
			flagCanJump, newState := dag.cjStrategy.CanJump(view, dag.state)
			if dag.logLevel > 4 {
				dag.log.Println("[DEBUG] CanJump", flagCanJump, newState)
			}
			if flagCanJump {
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

func (dag *MultiLeaderSailfish) Start() {
	dag.network.Start()
	go dag.main()
	go dag.CountDoneCBC()
	go dag.SendProceedSignal()
	if dag.logLevel > 2 {
		dag.log.Println("[INFO] DAG started")
	}
}

func (dag *MultiLeaderSailfish) GetCurState() *SailfishState {
	dag.stateLock.RLock()
	defer dag.stateLock.RUnlock()
	return dag.state
}

func (dag *MultiLeaderSailfish) proposeNode() {
	view := dag.GetCurState().view
	strongEdge, weakEdge, tc, nvc := dag.cjStrategy.GetNodeHead(view)
	cbcnode := newNodeSailfish(strongEdge, weakEdge, tc, nvc, dag.proposal.Generate())
	dag.network.propose(view, cbcnode)

	if dag.logLevel > 3 {
		dag.log.Println("[INFO] Leader", dag.network.I(), "proposed in view", view)
	}
}

func (dag *MultiLeaderSailfish) proposeTimeout() {
	view := dag.GetCurState().view
	dag.network.timeout(view)

	if dag.logLevel > 3 {
		dag.log.Println("[INFO] Broadcast Timeout in view", view)
	}
}

func (dag *MultiLeaderSailfish) proposeNovote() {
	view := dag.GetCurState().view
	nextAnchor := dag.cjStrategy.GetAnchor(view + 1)
	missingLeaders := dag.cjStrategy.MissingLeaders(view)
	for _, missingLeader := range missingLeaders {
		dag.network.novote(view, nextAnchor, missingLeader)
	}
	if dag.logLevel > 3 {
		dag.log.Println("[INFO] Sent NOVOTE in view", view, "for", missingLeaders, "to", nextAnchor)
	}
}

func (dag *MultiLeaderSailfish) SetState(view int, sf_state TYPE) {
	dag.stateLock.Lock()
	dag.state = NewSailfishState(view, sf_state)
	dag.stateLock.Unlock()
}

func (dag *MultiLeaderSailfish) main() {
	timer := time.NewTimer(dag.timeout)
	timer.Stop()
	for {
		select {
		case <-dag.proceedChan:
			state := dag.GetCurState()
			switch state.sf_state {
			case SF_PROPOSE:
				timer.Stop()
				timer = time.NewTimer(dag.roundTimeout(state.view))
				dag.proposeNode()
				dag.SetState(state.view, SF_PROPOSESENT)
			case SF_TIMEOUT:
				dag.proposeTimeout()
				dag.SetState(state.view, SF_TIMEOUTSENT)
			case SF_NOVOTE:
				dag.proposeNovote()
				nextAnchor := dag.cjStrategy.GetAnchor(state.view + 1)
				if nextAnchor == dag.network.I() {
					dag.SetState(state.view, SF_NOVOTESENT)
				} else {
					dag.SetState(state.view+1, SF_PROPOSE)
					go dag.SendProceedSignal()
				}
			}
		case <-timer.C:
			dag.stateLock.Lock()
			if dag.state.sf_state < SF_TIMEOUT && !dag.cjStrategy.HasMainLeader(dag.state.view) {
				dag.state.sf_state = SF_TIMEOUT
				go dag.SendProceedSignal()
			}
			dag.stateLock.Unlock()
		}

	}
}
