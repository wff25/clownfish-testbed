package dag

import (
	"log"
	"sync"
	"time"

	"clownfish/src/consensus/component"
	"clownfish/src/utils/hashTools"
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

func NewSailfishState(v int, state TYPE) *SailfishState {
	return &SailfishState{
		view:     v,
		sf_state: state,
	}
}

type Sailfish struct {
	DAGBase
	network  *network
	proposal component.Proposal

	stateLock                   sync.RWMutex // only for view
	state                       *SailfishState
	timeout                     time.Duration
	uniformTimeout              bool
	proceedChan                 chan struct{}
	fetchLock                   sync.Mutex
	fetchStarted                map[string]bool
	activeRound                 int
	activeTimer                 sfTimer
	timerGeneration             uint64
	timerArmedAt, timerDeadline time.Time
	timerExpired                bool
	timerEvents                 chan sfTimerEvent
	now                         func() time.Time
	makeTimer                   func(time.Duration, func()) sfTimer
	buildingRound               int

	readyLock       sync.Mutex
	requestedLogged map[int]bool
	cjStrategy      *CommitAndJumpSailfish
}

func NewSailfish(n, f int, timeout time.Duration, network *component.Network, database component.Database, proposal component.Proposal, thresSign *thressign.ThresSignContext, logger *log.Logger, logLevel int) *Sailfish {
	ldb := NewDatabaseWithLock(database)
	observer := getProposalObserver(proposal)
	dagBase := NewDAGBase(n, f, thresSign, ldb, observer, logger, logLevel)

	ctx := &Sailfish{
		DAGBase: *dagBase,

		network:  nil,
		proposal: proposal,

		stateLock:      sync.RWMutex{},
		state:          NewSailfishState(1, SF_PROPOSE),
		timeout:        timeout,
		uniformTimeout: false,
		proceedChan:    make(chan struct{}),
		timerEvents:    make(chan sfTimerEvent, 32),
		fetchLock:      sync.Mutex{},
		fetchStarted:   make(map[string]bool),

		cjStrategy: NewCommitAndJumpSailfish(n, f, ldb, thresSign, dagBase.certStore, logger, logLevel),
	}
	ctx.cjStrategy.selfID = network.I()
	ctx.network = newNetwork(network, ctx.DAGBase)
	return ctx
}

func (dag *Sailfish) SetUniformTimeout(enabled bool) *Sailfish {
	dag.uniformTimeout = enabled
	return dag
}

func (dag *Sailfish) SetLeaderSelectionMode(mode string) *Sailfish {
	dag.leaderSelection = component.NormalizeLeaderSelectionMode(mode)
	if dag.cjStrategy != nil {
		dag.cjStrategy.SetLeaderSelectionMode(dag.leaderSelection)
	}
	if dag.network != nil {
		dag.network.context.leaderSelection = dag.leaderSelection
	}
	return dag
}

func (dag *Sailfish) generateProposalPayload() []byte {
	return dag.proposal.Generate()
}

func (dag *Sailfish) roundTimeout(view int) time.Duration {
	if dag.uniformTimeout || dag.cjStrategy == nil {
		return dag.timeout
	}
	return dag.cjStrategy.GetRoundTimeout(dag.timeout, view)
}

func (dag *Sailfish) SendProceedSignal() {
	dag.proceedChan <- struct{}{}
}

func (dag *Sailfish) addCBCProgress(name string, proposer int, handler MsgHandler) []string {
	cbc, ok := handler.(*CBCHandler)
	if !ok {
		if dag.logLevel > 0 {
			dag.log.Println("[ERROR] expected CBC handler for", name)
		}
		return nil
	}
	progress := cbc.progressSnapshot()
	consumed := &cbc.consumed
	if progress.node != nil && progress.qc != nil && !sameCBCProgressQC(consumed.readyObserved, progress.qc) {
		consumed.readyObserved = progress.qc
	}
	if progress.needsFetch {
		dag.ensurePayloadFetch(name, proposer)
	}
	var recoveryUpdates []string
	accepted := false
	if progress.node != nil && progress.firstMessage && !consumed.firstMessage.Equal(progress.hash) {
		if err := dag.cjStrategy.AddFirstMsgVote(name, progress.hash, progress.node); err != nil {
			if dag.logLevel > 0 {
				dag.log.Println("[ERROR] AddFirstMsgVote failed", name, err)
			}
		} else {
			consumed.firstMessage = progress.hash
			accepted = true
		}
	}
	var updatedNodes []string
	if progress.node != nil && progress.qc != nil && !sameCBCProgressQC(consumed.admitted, progress.qc) {
		updated, err := dag.cjStrategy.addFrozenNode(name, progress.node, progress.qc)
		if err != nil {
			if dag.logLevel > 0 {
				dag.log.Println("[ERROR] AddNode failed", name, err)
			}
		} else {
			consumed.admitted = progress.qc
			accepted = true
			updatedNodes = updated
		}
	}
	if accepted {
		_, round, _, _ := ExtractName(name)
		if progress.node.TC != nil {
			recoveryUpdates = append(recoveryUpdates, GetTimeoutName(round-1))
		}
		if progress.node.NVC != nil {
			recoveryUpdates = append(recoveryUpdates, GetNovoteName(round-1))
		}
	}
	return mergeOrderingAvailable(updatedNodes, recoveryUpdates)
}

func (dag *Sailfish) CountDoneCBC() int {
	for {
		name := <-dag.cbcChannel
		if dag.processCBCProgressEvent(name) {
			go dag.SendProceedSignal()
		}
	}
}

// Ingest evidence and recheck commits before testing for a jump.
func (dag *Sailfish) processCBCProgressEvent(name string) bool {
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
	}

	dag.recheckCommits(view, updatedNodeName)

	// Observe control progress before applying the resulting view transition.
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
	// A recovered ancestor may unblock a pending proposal.
	if dag.state.sf_state == SF_PROPOSE && len(updatedNodeName) > 0 {
		flagUpdate = true
	}
	dag.stateLock.Unlock()
	return flagUpdate
}

func (dag *Sailfish) Start() {
	dag.network.Start()
	go dag.main()
	go dag.CountDoneCBC()
	go dag.SendProceedSignal()
	if dag.logLevel > 2 {
		dag.log.Println("[INFO] DAG started")
	}
}

func (dag *Sailfish) GetCurState() *SailfishState {
	dag.stateLock.RLock()
	defer dag.stateLock.RUnlock()
	snapshot := *dag.state
	return &snapshot
}

func (dag *Sailfish) proposeNode() {
	snapshot := dag.GetCurState()
	if snapshot.sf_state != SF_PROPOSE {
		return
	}
	view := snapshot.view
	node, err := dag.cjStrategy.BuildNode(view, dag.network.I(), nil)
	if err != nil {
		return
	}
	dag.stateLock.Lock()
	if dag.state.view != view || dag.state.sf_state != SF_PROPOSE || dag.buildingRound == view {
		dag.stateLock.Unlock()
		return
	}
	dag.buildingRound = view
	dag.activateRoundLocked(view)
	dag.stateLock.Unlock()
	defer func() {
		dag.stateLock.Lock()
		if dag.buildingRound == view {
			dag.buildingRound = 0
		}
		dag.stateLock.Unlock()
	}()
	payload := dag.generateProposalPayload()
	node.Proposal = payload
	node.ProposalHash = hashTools.Sha256(payload)
	node.ProposalSize = len(payload)
	dag.stateLock.Lock()
	defer dag.stateLock.Unlock()
	if dag.state.view != view || dag.state.sf_state != snapshot.sf_state {
		return
	}
	if !dag.cjStrategy.trySendProposal(view, node, func() bool { return dag.network.propose(view, node) }) {
		return
	}
	dag.state = NewSailfishState(view, SF_PROPOSESENT)
}

func (dag *Sailfish) proposeTimeout() {
	snapshot := dag.GetCurState()
	dag.stateLock.Lock()
	defer dag.stateLock.Unlock()
	if dag.state.view != snapshot.view || dag.state.sf_state != SF_TIMEOUT {
		return
	}
	dag.network.timeout(snapshot.view)
	dag.state = NewSailfishState(snapshot.view, SF_TIMEOUTSENT)
}

func (dag *Sailfish) proposeNovote() {
	snapshot := dag.GetCurState()
	dag.stateLock.Lock()
	defer dag.stateLock.Unlock()
	if dag.state.view != snapshot.view || dag.state.sf_state != SF_NOVOTE {
		return
	}
	next := dag.cjStrategy.GetAnchor(snapshot.view + 1)
	if !dag.cjStrategy.trySendNoVote(snapshot.view, func() bool { return dag.network.novote(snapshot.view, next) }) {
		return
	}
	if next == dag.network.I() {
		dag.state = NewSailfishState(snapshot.view, SF_NOVOTESENT)
	} else {
		dag.state = NewSailfishState(snapshot.view+1, SF_PROPOSE)
		go dag.SendProceedSignal()
	}
}

func (dag *Sailfish) SetState(view int, sf_state TYPE) {
	dag.stateLock.Lock()
	if view < dag.state.view || (view == dag.state.view && sf_state < dag.state.sf_state) {
		dag.stateLock.Unlock()
		return
	}
	dag.state = NewSailfishState(view, sf_state)
	dag.stateLock.Unlock()
}

func (dag *Sailfish) main() {
	for {
		select {
		case <-dag.proceedChan:
			state := dag.GetCurState()
			switch state.sf_state {
			case SF_PROPOSE:
				dag.proposeNode()
			case SF_TIMEOUT:
				dag.proposeTimeout()
			case SF_NOVOTE:
				dag.proposeNovote()
			default:
			}
		case event := <-dag.timerEvents:
			dag.handleTimerEvent(event)
		}
	}
}
