package dag

import (
	"clownfish/src/utils/serialize"
	"context"
	"fmt"
	"sync"
	"time"
)

const RoundSyncBasic = "basic"
const RoundSyncPrevious = "newround_prev_round"

// RoundSyncOff disables NewRound and keeps strict admission.
const RoundSyncOff = "newround_off"

// newRoundAssist coalesces certificate updates for the next round.
type newRoundAssist struct {
	dag             *Clownfish
	ctx             context.Context
	cancel          context.CancelFunc
	once            sync.Once
	mu              sync.Mutex
	pending         map[int]bool
	sent            map[int]bool
	received        map[string]bool
	bundles         map[int]*VerifiedNewRound
	deferredAdvance *VerifiedNewRound // protected by dag.stateLock
	wake            chan struct{}
	incoming        chan Message
	outgoing        chan *NewRoundMessage
}

func (dag *Clownfish) SetRoundSyncMode(mode string) *Clownfish {
	if mode == "" {
		mode = RoundSyncBasic
	}
	if mode != RoundSyncBasic && mode != RoundSyncPrevious && mode != RoundSyncOff {
		panic("unsupported Clownfish roundSyncMode: " + mode)
	}
	if mode == RoundSyncOff && dag.newround != nil {
		panic("newround_off must be selected before NewRound helper allocation")
	}
	if err := dag.cjStrategy.SetRoundSyncMode(mode); err != nil {
		panic(err)
	}
	dag.roundSyncMode = mode
	dag.network.context.strictReferences = mode != RoundSyncBasic
	if mode != RoundSyncPrevious {
		return dag
	}
	if dag.tcMode {
		panic("NewRound assist is not a CF+TC mode")
	}
	if err := dag.certStore.BindNewRoundContext(dag.thresSign, dag.n, dag.f); err != nil {
		panic(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	a := &newRoundAssist{dag: dag, ctx: ctx, cancel: cancel, pending: make(map[int]bool), sent: make(map[int]bool), received: make(map[string]bool), bundles: make(map[int]*VerifiedNewRound), wake: make(chan struct{}, 1), incoming: make(chan Message, max(1, dag.n)), outgoing: make(chan *NewRoundMessage, max(1, dag.n))}
	dag.newround = a
	dag.network.newround = a
	return dag
}

func (a *newRoundAssist) start() {
	a.once.Do(func() { go a.events(); go a.validateLoop(); go a.sendLoop() })
}

func (a *newRoundAssist) notify(round int) {
	if round <= 1 {
		return
	}
	a.mu.Lock()
	if !a.sent[round] {
		a.pending[round] = true
	}
	a.mu.Unlock()
	select {
	case a.wake <- struct{}{}:
	default:
	}
}

func (a *newRoundAssist) enqueue(msg Message) {
	select {
	case a.incoming <- msg:
	default:
	}
}

func (a *newRoundAssist) events() {
	for {
		select {
		case <-a.ctx.Done():
			return
		case <-a.wake:
			// Sign only bundles that fit in the send queue.
			for {
				a.mu.Lock()
				capacity := cap(a.outgoing) - len(a.outgoing)
				rounds := make([]int, 0, capacity)
				if capacity > 0 {
					for round := range a.pending {
						rounds = append(rounds, round)
						delete(a.pending, round)
						if len(rounds) == capacity {
							break
						}
					}
				}
				a.mu.Unlock()
				if len(rounds) == 0 {
					break
				}
				for _, round := range rounds {
					a.tryQueue(round)
				}
			}
		}
	}
}

func (a *newRoundAssist) tryQueue(round int) {
	a.mu.Lock()
	if a.sent[round] {
		a.mu.Unlock()
		return
	}
	if len(a.outgoing) == cap(a.outgoing) {
		a.pending[round] = true
		a.mu.Unlock()
		return
	}
	a.mu.Unlock()
	d := a.dag
	// Earlier pre-arrival QCs are retried by the legal round transition event.
	if d.GetCurState().view < round-1 {
		return
	}
	certs := d.certStore.GetVerifiedRound(round-1, d.n)
	if len(certs) < d.n-d.f {
		return
	}
	var leader *QC
	name := GetCBCName(round-1, d.cjStrategy.GetAnchor(round-1))
	for _, q := range certs {
		if q.NodeId == name {
			leader = q
			break
		}
	}
	var nvc *QCBase
	if leader == nil {
		d.cjStrategy.Lock.RLock()
		nvc = cloneQCBase(d.cjStrategy.NVCs[round-1])
		d.cjStrategy.Lock.RUnlock()
		if nvc == nil {
			return
		}
	}
	// Put the mandatory LC first, then retain exactly q distinct proposers.
	selected := make([]*QC, 0, d.n-d.f)
	if leader != nil {
		selected = append(selected, leader)
	}
	for _, q := range certs {
		if len(selected) == d.n-d.f {
			break
		}
		if q != leader {
			selected = append(selected, q)
		}
	}
	msg, err := NewSignedNewRound(d.network.I(), round, d.n, d.f, d.leaderSelection, selected, leader, nvc, d.thresSign)
	if err != nil {
		return
	}
	a.mu.Lock()
	if a.sent[round] {
		a.mu.Unlock()
		return
	}
	select {
	case a.outgoing <- msg:
		a.sent[round] = true
	default:
		a.pending[round] = true
	}
	a.mu.Unlock()
}

func (a *newRoundAssist) sendLoop() {
	for {
		select {
		case <-a.ctx.Done():
			return
		case msg := <-a.outgoing:
			// Retry queued work when a send slot opens.
			select {
			case a.wake <- struct{}{}:
			default:
			}
			if msg.TargetLeader == a.dag.network.I() {
				a.accept(msg, msg.Source)
				continue
			}
			data := serialize.Serialize(newMessage(msg.Source, GetNewRoundName(msg.TargetRound, msg.Source), serialize.Serialize(msg)))
			for attempt := 0; attempt < 3; attempt++ {
				ctx, cancel := context.WithTimeout(a.ctx, 300*time.Millisecond)
				err := a.dag.network.network.WriteContext(ctx, data, msg.TargetLeader)
				cancel()
				if err == nil {
					break
				}
				if a.ctx.Err() != nil {
					return
				}
			}
		}
	}
}

func (a *newRoundAssist) validateLoop() {
	for {
		select {
		case <-a.ctx.Done():
			return
		case wire := <-a.incoming:
			var msg NewRoundMessage
			if err := serialize.Deserialize(wire.MsgBytes, &msg); err != nil || wire.InstanceId != GetNewRoundName(msg.TargetRound, msg.Source) {
				continue
			}
			a.accept(&msg, wire.From)
		}
	}
}

func (a *newRoundAssist) accept(msg *NewRoundMessage, from int) {
	d := a.dag
	v, err := ValidateNewRound(msg, from, d.network.I(), d.n, d.f, d.leaderSelection, d.thresSign, d.certStore)
	if err != nil {
		return
	}
	// Source authentication and QC-byte checks run even for duplicate messages.
	key := fmt.Sprintf("%d/%d", from, v.TargetRound)
	a.mu.Lock()
	if a.received[key] {
		a.mu.Unlock()
		return
	}
	a.received[key] = true
	a.mu.Unlock()
	// Save the bundle before QC installation wakes the proposal loop.
	d.stateLock.Lock()
	if v.TargetRound >= d.state.view && !d.cjStrategy.HasSentProposal(v.TargetRound) {
		a.mu.Lock()
		if a.bundles[v.TargetRound] == nil {
			a.bundles[v.TargetRound] = v
		}
		a.mu.Unlock()
	}
	d.stateLock.Unlock()
	v.Install(d.certStore) // normal CBC/fetch delivery, outside graph/state locks
	if v.NVC != nil {
		d.cjStrategy.AddNVC(v.TargetRound-1, v.NVC)
	}
	d.stateLock.Lock()
	if v.TargetRound >= d.state.view && !d.cjStrategy.HasSentProposal(v.TargetRound) {
		a.mu.Lock()
		if _, ok := a.bundles[v.TargetRound]; !ok {
			a.bundles[v.TargetRound] = v
		}
		a.mu.Unlock()
		a.advanceLocked(v)
	}
	d.signalJumpProgressLocked()
	d.stateLock.Unlock()
	a.discardBefore(d.GetCurState().view)
	d.SendProceedSignal()
}

func (a *newRoundAssist) advanceLocked(v *VerifiedNewRound) {
	d := a.dag
	if v.TargetRound <= d.state.view || !d.cjStrategy.CertifiedProposalReady(v.TargetRound, v.CertifiedRefs, v.PreviousLeader, v.NVC) {
		return
	}
	if d.jumpProgress != nil {
		if a.deferredAdvance == nil || v.TargetRound > a.deferredAdvance.TargetRound {
			a.deferredAdvance = v
		}
		return
	}
	d.advanceAfterFastVotesLocked(v.TargetRound, max(2, d.state.view), v.TargetRound-1, func() {
		d.state = NewClownfishState(v.TargetRound, CL_PROPOSE)
		a.discardBefore(v.TargetRound)
		d.SendProceedSignal()
	})
}

func (a *newRoundAssist) resumeAdvanceLocked() {
	if v := a.deferredAdvance; v != nil {
		a.deferredAdvance = nil
		a.advanceLocked(v)
	}
}

func (a *newRoundAssist) discardBefore(round int) {
	a.mu.Lock()
	for target := range a.bundles {
		if target < round {
			delete(a.bundles, target)
		}
	}
	a.mu.Unlock()
}

func (dag *Clownfish) certifiedBundle(round int) *VerifiedNewRound {
	if dag.newround == nil {
		return nil
	}
	a := dag.newround
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.bundles[round]
}

func (dag *Clownfish) proposalReady(round int) bool {
	if dag.tcMode {
		return dag.cjStrategy.TCProposalReady(round)
	}
	if dag.cjStrategy.ProposalReady(round) {
		return true
	}
	v := dag.certifiedBundle(round)
	return v != nil && dag.cjStrategy.CertifiedProposalReady(round, v.CertifiedRefs, v.PreviousLeader, v.NVC)
}

func (dag *Clownfish) canActivate(round int) bool {
	return dag.proposalReady(round)
}
