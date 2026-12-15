package dag

import (
	"log"
	"sync"
	"sync/atomic"
	"time"

	"clownfish/src/byzantine"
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

type ClownfishState struct {
	view     int
	cl_state TYPE
}

func NewClownfishState(v int, state TYPE) *ClownfishState {
	return &ClownfishState{
		view:     v,
		cl_state: state,
	}
}

type Clownfish struct {
	DAGBase
	network  *network
	proposal component.Proposal

	stateLock       sync.RWMutex
	state           *ClownfishState
	jumpProgress    chan struct{} // non-nil during a jump, protected by stateLock
	timeout         time.Duration
	tauPrime        time.Duration
	proceedChan     chan struct{}
	certificateChan chan struct{}
	fetchLock       sync.Mutex
	fetchStarted    map[string]bool
	roundSyncMode   string
	newround        *newRoundAssist
	activeRound     atomic.Int64
	cjStrategy      *CommitAndJumpClownfish
}

func NewClownfish(n, f int, timeout time.Duration, network *component.Network, database component.Database, proposal component.Proposal, thresSign *thressign.ThresSignContext, logger *log.Logger, logLevel int) *Clownfish {
	ldb := NewDatabaseWithLock(database)
	observer := getProposalObserver(proposal)
	dagBase := NewDAGBase(n, f, thresSign, ldb, observer, logger, logLevel)

	ctx := &Clownfish{
		DAGBase: *dagBase,

		network:  nil,
		proposal: proposal,

		stateLock:       sync.RWMutex{},
		state:           NewClownfishState(1, CL_PROPOSE),
		timeout:         timeout,
		tauPrime:        2500 * time.Millisecond,
		proceedChan:     make(chan struct{}, 1),
		certificateChan: make(chan struct{}, 1),

		fetchLock:    sync.Mutex{},
		fetchStarted: make(map[string]bool),

		cjStrategy: NewCommitAndJumpClownfish(n, f, network.I(), ldb, thresSign, dagBase.certStore, logger, logLevel),
	}
	ctx.cjStrategy.ensureOrderingAvailableLocked()
	ctx.network = newNetwork(network, ctx.DAGBase)
	ctx.certStore.setCertificateSink(func(qc *QC) {
		// Coalesce certificate notifications.
		select {
		case ctx.certificateChan <- struct{}{}:
		default:
		}
		if ctx.newround != nil {
			_, r, _, _ := ExtractName(qc.NodeId)
			ctx.newround.notify(r + 1)
		}
	})
	return ctx
}

// SetBalancedBroadcast enables coded leader broadcasts before Start.
func (dag *Clownfish) SetBalancedBroadcast(enabled bool) *Clownfish {
	dag.balancedBroadcast = enabled
	dag.network.context.balancedBroadcast = enabled
	dag.cjStrategy.balancedBroadcast = enabled
	dag.certStore.balancedBroadcast = enabled
	return dag
}

func (dag *Clownfish) SetFastVoteTimeout(timeout time.Duration) *Clownfish {
	if timeout > 0 {
		dag.tauPrime = timeout
	}
	return dag
}

func (dag *Clownfish) SetLeaderSelectionMode(mode string) *Clownfish {
	dag.leaderSelection = component.NormalizeLeaderSelectionMode(mode)
	if dag.cjStrategy != nil {
		dag.cjStrategy.SetLeaderSelectionMode(dag.leaderSelection)
	}
	if dag.network != nil {
		dag.network.context.leaderSelection = dag.leaderSelection
	}
	return dag
}

func (dag *Clownfish) generateProposalPayload() []byte {
	return dag.proposal.Generate()
}

func (dag *Clownfish) SendProceedSignal() {
	select {
	case dag.proceedChan <- struct{}{}:
	default:
	}
}

func (dag *Clownfish) addCBCProgress(name string, proposer int, handler MsgHandler) []string {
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
	if progress.node != nil && progress.firstMessage && !consumed.firstMessage.Equal(progress.hash) {
		if err := dag.cjStrategy.AddFirstMsgVote(name, progress.hash, progress.node); err != nil {
			if dag.logLevel > 0 {
				dag.log.Println("[ERROR] AddFirstMsgVote failed", name, err)
			}
		} else {
			consumed.firstMessage = progress.hash
		}
	}
	if progress.node != nil && progress.qc != nil && !sameCBCProgressQC(consumed.admitted, progress.qc) {
		updated, err := dag.cjStrategy.addFrozenNode(name, progress.node, progress.qc)
		if err != nil {
			if dag.logLevel > 0 {
				dag.log.Println("[ERROR] AddNode failed", name, err)
			}
			return nil
		}
		consumed.admitted = progress.qc
		return updated
	}
	return nil
}

func (dag *Clownfish) CountDoneCBC() int {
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
			if dag.tcMode {
				if tc := handler.(*tcTimeoutHandler).GetTC(); tc != nil {
					dag.cjStrategy.AddTC(view, tc)
					if dag.logLevel > 2 {
						dag.log.Printf("[INFO] [Clownfish+TC] TC round=%d", view)
					}
				}
			}
		case "novote":
			if nvc := handler.(*NOVOTEHandler).GetNVC(); nvc != nil {
				dag.cjStrategy.AddNVC(view, nvc)
				if dag.newround != nil {
					dag.newround.notify(view + 1)
				}
				if dag.tcMode && dag.logLevel > 2 {
					dag.log.Printf("[INFO] [Clownfish+TC] NVC round=%d", view)
				}
			}
		case "fastvote":
			if fv := handler.(*FASTVOTEHandler).GetFastVote(); fv != nil {
				dag.cjStrategy.AddFastVote(fv)
			}
		}

		dag.recheckCommits(view, updatedNodeName)

		dag.recheckControl(view)
	}
}

func (dag *Clownfish) Start() {
	if dag.newround != nil {
		dag.newround.start()
	}
	dag.network.Start()
	go dag.main()
	go dag.CountDoneCBC()
	go dag.SendProceedSignal()
	if dag.logLevel > 2 {
		dag.log.Println("[INFO] DAG started")
	}
}

func (dag *Clownfish) GetCurState() *ClownfishState {
	dag.stateLock.RLock()
	defer dag.stateLock.RUnlock()
	snapshot := *dag.state
	return &snapshot
}

// Hold stateLock through the send to prevent a concurrent round change.
func (dag *Clownfish) proposeNode() bool { return dag.proposeNodeFor(dag.GetCurState().view) }
func (dag *Clownfish) proposeNodeFor(expectedRound int) bool {
	dag.stateLock.Lock()
	defer dag.stateLock.Unlock()
	view := dag.state.view
	if dag.jumpProgress != nil || view != expectedRound || dag.state.cl_state != CL_PROPOSE {
		return false
	}
	if !dag.proposalReady(view) {
		return false
	}
	payload := dag.generateProposalPayload()
	node := dag.cjStrategy.BuildNode(view, dag.network.I(), payload)
	if node == nil {
		return false
	}
	if !dag.cjStrategy.TrySendProposal(view, node, func() bool { return dag.network.propose(view, node) }) {
		return false
	}
	dag.state = NewClownfishState(view, CL_PROPOSESENT)
	missingBodies := 0
	for _, ref := range node.StrongEdge {
		if !dag.certStore.HasVerifiedBody(ref.NodeId, ref.NodeHash) {
			missingBodies++
		}
	}

	if dag.newround != nil {
		dag.newround.mu.Lock()
		delete(dag.newround.bundles, view)
		dag.newround.mu.Unlock()
	}
	return true
}

func (dag *Clownfish) SetCensorship(cfg byzantine.Config) *Clownfish {
	dag.censorship = cfg.Clone()
	dag.network.context.censorship = cfg.Clone()
	dag.cjStrategy.SetCensorship(cfg)
	return dag
}

func (dag *Clownfish) proposeNovote() { dag.proposeNovoteFor(dag.GetCurState().view) }
func (dag *Clownfish) proposeNovoteFor(expectedRound int) {
	dag.stateLock.Lock()
	defer dag.stateLock.Unlock()
	if dag.jumpProgress != nil || dag.state.view != expectedRound || dag.state.cl_state != CL_NOVOTE {
		return
	}
	view := dag.state.view
	dag.cjStrategy.TrySendNoVote(view, func() bool { return dag.network.novote(view) })
}

func (dag *Clownfish) awaitAndMaybeSendFastVote(voteRound int) {
	dag.sendFastVote(voteRound, voteRound, time.Now().Add(dag.tauPrime), nil)
}

// sendFastVote rechecks pending rounds on certificate arrival or timeout.
func (dag *Clownfish) sendFastVote(start, end int, expires time.Time, progress <-chan struct{}) {
	c := dag.cjStrategy
	var pending []int
	for r := start; r <= end; r++ {
		if c.HasSentProposal(r) {
			continue
		}
		pending = append(pending, r)
	}
	var deadline *time.Timer
	for len(pending) > 0 {
		changed := dag.certStore.Changed()
		remaining := pending[:0]
		for _, r := range pending {
			switch status := c.fastVoteStatus(r); {
			case status != "eligible" && status != "leader_unavailable":
			case !time.Now().Before(expires):
			case status == "eligible":
				c.TrySendFastVote(r, func() bool {
					// Check the deadline under the graph lock, even on a certificate wakeup.
					if !time.Now().Before(expires) {
						return false
					}
					return dag.network.fastvoteIf(r, NewFastVote(r, dag.network.I(), c.GetAnchor(r-1)),
						func() bool { return time.Now().Before(expires) })
				})
			default:
				remaining = append(remaining, r)
				continue
			}
		}
		pending = remaining
		if len(pending) == 0 {
			return
		}
		if deadline == nil {
			deadline = time.NewTimer(max(0, time.Until(expires)))
			defer deadline.Stop()
		}
		select {
		case <-deadline.C:
			return
		case <-changed:
		case <-progress:
		}
	}
}

// Reserve the jump before releasing stateLock to wait for votes.
func (dag *Clownfish) advanceAfterFastVotesLocked(target, start, end int, advance func()) {
	if target <= dag.state.view+1 || start <= 0 {
		advance()
		return
	}
	if dag.state.view >= 2 && !dag.cjStrategy.HasSentProposal(dag.state.view) {
		start = min(start, dag.state.view)
	}
	for r := start; r <= end; r++ {
		status := dag.cjStrategy.fastVoteStatus(r)
		if status == "eligible" || status == "leader_unavailable" {
			expires := time.Now().Add(dag.tauPrime)
			progress := make(chan struct{}, 1)
			dag.jumpProgress = progress
			go func() {
				dag.sendFastVote(start, end, expires, progress)
				dag.stateLock.Lock()
				dag.jumpProgress = nil
				advance()
				if dag.newround != nil {
					dag.newround.resumeAdvanceLocked()
				}
				dag.stateLock.Unlock()
				dag.recheckControl(0)
			}()
			return
		}
	}
	advance()
}

func (dag *Clownfish) signalJumpProgressLocked() {
	select {
	case dag.jumpProgress <- struct{}{}:
	default:
	}
}

func (dag *Clownfish) SetState(view int, cl_state TYPE) {
	dag.stateLock.Lock()
	if dag.jumpProgress == nil && (view > dag.state.view || (view == dag.state.view && cl_state > dag.state.cl_state)) {
		newTarget := view > dag.state.view
		dag.state = NewClownfishState(view, cl_state)
		if newTarget {
			if dag.newround != nil {
				dag.newround.discardBefore(view)
				dag.newround.notify(view)
				dag.newround.notify(view + 1)
			}
		}
	}
	dag.stateLock.Unlock()
}

func (dag *Clownfish) main() {
	timer := time.NewTimer(dag.timeout)
	timer.Stop()
	var timerRound int
	armTimer := func(round int, activeAt time.Time) {
		timer.Stop()
		timerRound = round
		// Start the timeout at round activation.
		remaining := time.Until(activeAt.Add(dag.timeout))
		if remaining < 0 {
			remaining = 0
		}
		timer = time.NewTimer(remaining)
	}
	for {
		select {
		case <-dag.certificateChan:
			dag.recheckControl(0)
		case <-dag.proceedChan:
			state := dag.GetCurState()
			switch state.cl_state {
			case CL_PROPOSE:
				// Only leaders wait for proposal dependencies.
				dag.stateLock.Lock()
				if dag.jumpProgress != nil || dag.state.view != state.view || dag.state.cl_state != CL_PROPOSE || !dag.canActivate(state.view) {
					dag.stateLock.Unlock()
					continue
				}
				if timerRound != state.view {
					activeAt := time.Now()
					dag.activeRound.Store(int64(state.view))
					armTimer(state.view, activeAt)
				}
				dag.stateLock.Unlock()
				dag.proposeNodeFor(state.view)
			case CL_NOVOTE:
				dag.proposeNovoteFor(state.view)
				dag.SetState(state.view, CL_NOVOTESENT)
			default:
			}
		case <-timer.C:
			dag.stateLock.Lock()
			if dag.jumpProgress != nil || timerRound != dag.state.view || int64(timerRound) != dag.activeRound.Load() || (dag.state.cl_state != CL_PROPOSESENT && dag.state.cl_state != CL_PROPOSE) {
				dag.stateLock.Unlock()
				continue
			}
			if dag.tcMode {
				view := dag.state.view
				if !dag.cjStrategy.HasCertifiedLeader(view) {
					dag.network.timeout(view)
				}
			} else if dag.state.cl_state < CL_NOVOTE && !dag.cjStrategy.HasCertifiedLeader(dag.state.view) {
				dag.state.cl_state = CL_NOVOTE

				go dag.SendProceedSignal()
			}
			dag.stateLock.Unlock()
		}
	}
}

func (dag *Clownfish) recheckControl(view int) {
	dag.stateLock.Lock()
	defer dag.stateLock.Unlock()
	if dag.jumpProgress != nil {
		dag.signalJumpProgressLocked()
		return
	}
	flagUpdate, newState, skipStart, skipEnd := dag.cjStrategy.CanAdvance(dag.state)
	if flagUpdate {
		usedTCRecovery := dag.tcMode && newState.cl_state == CL_NOVOTE
		if usedTCRecovery {
			if !dag.recoverTCRoundLocked(newState.view) {
				return
			}
			newState = NewClownfishState(newState.view+1, CL_PROPOSE)
		}
		dag.advanceAfterFastVotesLocked(newState.view, skipStart, skipEnd, func() {
			dag.state = newState
			if dag.newround != nil {
				dag.newround.discardBefore(newState.view)
				dag.newround.notify(newState.view)
				dag.newround.notify(newState.view + 1)
			}
			go dag.SendProceedSignal()
		})
	} else if dag.state.cl_state == CL_PROPOSE && dag.proposalReady(dag.state.view) {
		go dag.SendProceedSignal()
	}
}
