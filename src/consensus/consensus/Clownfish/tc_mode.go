package dag

import (
	"bytes"
	"errors"
	"log"

	sailfish "clownfish/src/consensus/consensus/Sailfish"
	thressign "clownfish/src/utils/thresSign"
)

type tcTimeoutHandler struct{ *sailfish.TMOHandler }

func newTCTimeoutHandler(i, n, f int, name string, sign *thressign.ThresSignContext, done chan string, logger *log.Logger, level int) *tcTimeoutHandler {
	return &tcTimeoutHandler{sailfish.NewTMOHandler(i, n, f, name, sign, done, logger, level)}
}

func tcSends(in []*sailfish.SendTuple) []*SendTuple {
	out := make([]*SendTuple, 0, len(in))
	for _, s := range in {
		send := newSendTuple(s.To, s.SendBytes)
		out = append(out, send)
	}
	return out
}

func (h *tcTimeoutHandler) HandleMessage(data []byte) ([]*SendTuple, error) {
	out, err := h.TMOHandler.HandleMessage(data)
	return tcSends(out), err
}

func (h *tcTimeoutHandler) HandleMessageFrom(data []byte, from int, name string) ([]*SendTuple, error) {
	out, err := h.TMOHandler.HandleMessageFrom(data, from, name)
	return tcSends(out), err
}

func (h *tcTimeoutHandler) GetTC() *QCBase {
	q := h.TMOHandler.GetTC()
	if q == nil {
		return nil
	}
	return NewQCBase(append([]byte(nil), q.BaseBytes...), append(thressign.Signature(nil), q.QC...))
}

func (dag *Clownfish) SetTCMode(enabled bool) *Clownfish {
	if enabled && dag.roundSyncMode == RoundSyncPrevious {
		panic("NewRound assist cannot be combined with CF+TC")
	}
	dag.tcMode = enabled
	dag.certStore.tcMode = enabled
	dag.cjStrategy.tcMode = enabled
	dag.network.context.tcMode = enabled
	return dag
}

func validRecoveryQC(q *QCBase, expected string, sign *thressign.ThresSignContext) bool {
	return validRecoveryQCAt(q, expected, sign, "recovery_validation", "")
}

func validRecoveryQCAt(q *QCBase, expected string, sign *thressign.ThresSignContext, context, lockName string) bool {
	return q != nil && sign != nil && bytes.Equal(q.BaseBytes, []byte(expected)) && sign.VerifyRecoveryAt([]byte(expected), q.QC, context, lockName) == nil
}

// A path to the previous leader must start with that leader's reference.
func validateTCVertex(name string, node *NodeClownfish, n, f int, mode string, sign *thressign.ThresSignContext, store *VerifiedCertStore) error {
	return validateTCVertexAt(name, node, n, f, mode, sign, store, "vertex_validation", "")
}

func validateTCVertexAt(name string, node *NodeClownfish, n, f int, mode string, sign *thressign.ThresSignContext, store *VerifiedCertStore, context, lockName string) (result error) {
	_, round, source, _ := ExtractName(name)
	if node == nil || round < 1 || source < 0 || source >= n || name != GetCBCName(round, source) {
		return errors.New("TC vertex: invalid instance")
	}
	if err := validateClownfishVertex(name, node, n, f, mode, false); err != nil {
		return err
	}
	if err := ValidateNodeClownfishRefs(node, sign, store); err != nil {
		return err
	}
	for _, ref := range node.GetEdge() {
		_, r, p, _ := ExtractName(ref.NodeId)
		if r < 1 || r >= round || p < 0 || p >= n || ref.NodeId != GetCBCName(r, p) {
			return errors.New("TC vertex: reference must be canonical and strictly older")
		}
	}
	if node.TC != nil && !validRecoveryQCAt(node.TC, GetTimeoutName(round-1), sign, context, lockName) {
		return errors.New("TC vertex: invalid TC")
	}
	if node.NVC != nil && !validRecoveryQCAt(node.NVC, GetNovoteName(round-1), sign, context, lockName) {
		return errors.New("TC vertex: invalid NVC")
	}
	if round == 1 {
		if node.TC != nil || node.NVC != nil || len(node.GetEdge()) != 0 {
			return errors.New("TC vertex: invalid genesis references")
		}
		return nil
	}
	previous := GetCBCName(round-1, LeaderForView(round-1, n, mode))
	hasLeader := node.LeaderEdge != nil && node.LeaderEdge.NodeId == previous
	for _, ref := range node.StrongEdge {
		if source == LeaderForView(round, n, mode) && ref.NodeId == previous {
			hasLeader = true
		}
	}
	if node.LeaderEdge != nil {
		_, r, p, _ := ExtractName(node.LeaderEdge.NodeId)
		if p != LeaderForView(r, n, mode) {
			return errors.New("TC vertex: leader edge is not scheduled leader")
		}
	}
	if !hasLeader && node.TC == nil {
		return errors.New("TC vertex: missing previous leader and TC")
	}
	if source == LeaderForView(round, n, mode) {
		seen := make(map[int]bool)
		for _, ref := range node.StrongEdge {
			_, r, p, _ := ExtractName(ref.NodeId)
			if r != round-1 || seen[p] {
				return errors.New("TC vertex: invalid strong-edge round or duplicate source")
			}
			seen[p] = true
		}
		if len(seen) < n-f {
			return errors.New("TC vertex: leader needs quorum of previous strong edges")
		}
		if !hasLeader && node.NVC == nil {
			return errors.New("TC vertex: next leader missing NVC")
		}
	}
	return nil
}

func (c *CommitAndJumpClownfish) AddTC(view int, tc *QCBase) bool {
	if !validRecoveryQCAt(tc, GetTimeoutName(view), c.thresSign, "graph_add_tc", "") {
		return false
	}
	c.Lock.Lock()
	defer c.Lock.Unlock()
	c.TCs[view] = cloneQCBase(tc)
	return true
}

func (c *CommitAndJumpClownfish) buildTCNodeLocked(view, self int, proposal []byte) *NodeClownfish {
	node := newNodeClownfish(nil, nil, nil, nil, nil, proposal)
	if view == 1 {
		return node
	}
	previous := GetCBCName(view-1, c.GetAnchor(view-1))
	if c.Graph.SeeHistory[previous] && !c.SentNoVote[view-1] {
		node.LeaderEdge = cloneNodeRef(&c.Graph.NodeDigests[previous].NodeRef)
	} else {
		node.TC = cloneQCBase(c.TCs[view-1])
		if old := c.Graph.LastLeader; old != nil {
			_, r, _, _ := ExtractName(old.NodeId)
			if r < view && !c.SentNoVote[r] {
				node.LeaderEdge = cloneNodeRef(old)
			}
		}
	}
	if !c.coversFastVoteLocked(node.LeaderEdge) {
		node.LeaderEdge = c.legalLeaderEdgeLocked(view)
	}
	if self == c.GetAnchor(view) {
		node.StrongEdge = c.Graph.GetNodeRefPerView(view-1, c.n)
		// NoVote leaves the vertex eligible for the strong-edge quorum.
		if !c.Graph.SeeHistory[previous] {
			node.NVC = cloneQCBase(c.NVCs[view-1])
		}
		node.WeakEdge = c.Graph.selectWeakEdges(node, view, c.f, c.censorship, self)
	}
	c.setSelfEdgesLocked(node, view, self)
	c.setRandomEdgesLocked(node, view, self)
	return node
}

func (c *CommitAndJumpClownfish) tcProposalReadyLocked(view int) bool {
	if view == 1 {
		return true
	}
	previous := GetCBCName(view-1, c.GetAnchor(view-1))
	hasLeader := c.Graph.SeeHistory[previous]
	if (!hasLeader || c.SentNoVote[view-1]) && c.TCs[view-1] == nil {
		return false
	}
	if c.selfID == c.GetAnchor(view) {
		return c.Graph.HasEnoughNodes(view-1, c.n, c.n-c.f) && (hasLeader || c.NVCs[view-1] != nil)
	}
	return true
}

func (c *CommitAndJumpClownfish) TCProposalReady(view int) bool {
	c.Lock.RLock()
	defer c.Lock.RUnlock()
	return c.tcProposalReadyLocked(view)
}

func (c *CommitAndJumpClownfish) canAdvanceTCLocked(state *ClownfishState) (bool, *ClownfishState, int, int) {
	target := state.view
	max := c.highestKnownRoundLocked()
	for r := range c.TCs {
		if r > max {
			max = r
		}
	}
	for r := state.view; r <= max; r++ {
		leader := c.Graph.SeeHistory[GetCBCName(r, c.GetAnchor(r))]
		quorum := c.Graph.HasEnoughNodes(r, c.n, c.n-c.f)
		if quorum && leader && !c.SentNoVote[r] && c.tcProposalReadyLocked(r+1) {
			target = r + 1
			continue
		}
		// Current-round recovery records NoVote and advances atomically.
		if r == state.view && !leader && quorum && c.TCs[r] != nil && !c.SentNoVote[r] {
			s := NewClownfishState(r, CL_NOVOTE)
			return true, s, 0, 0
		}
		if (leader || c.NVCs[r] != nil) && (quorum || c.Graph.HasEnoughFirstMessages(r+1, c.f+1)) && c.tcProposalReadyLocked(r+1) {
			target = r + 1
		}
	}
	if target == state.view {
		return false, nil, 0, 0
	}
	a, b := 0, 0
	if target > state.view+1 {
		a = state.view + 1
		b = target - 1
	}
	next := NewClownfishState(target, CL_PROPOSE)
	return true, next, a, b
}

// Hold the state lock across NoVote and round advancement.
func (dag *Clownfish) recoverTCRoundLocked(view int) bool {
	c := dag.cjStrategy
	c.Lock.Lock()
	defer c.Lock.Unlock()
	if c.SentVote[view] || c.SentNoVote[view] || c.Graph.SeeHistory[GetCBCName(view, c.GetAnchor(view))] || c.TCs[view] == nil || !c.Graph.HasEnoughNodes(view, c.n, c.n-c.f) {
		return false
	}
	if !dag.network.novote(view) {
		return false
	}
	c.SentNoVote[view] = true
	if c.Graph.LastLeader != nil {
		_, r, _, _ := ExtractName(c.Graph.LastLeader.NodeId)
		if r == view {
			c.Graph.LastLeader = nil
		}
	}
	if dag.logLevel > 2 {
		dag.log.Printf("[INFO] [Clownfish+TC] NoVote round=%d to=%d advance=%d", view, c.GetAnchor(view+1), view+1)
	}
	return true
}

func (c *CommitAndJumpClownfish) HasSentNoVote(view int) bool {
	c.Lock.RLock()
	defer c.Lock.RUnlock()
	return c.SentNoVote[view]
}

func tcProtocolLabel(enabled bool) string {
	if enabled {
		return "Clownfish+TC"
	}
	return "Clownfish"
}

func clownfishProtocolLabel(tcMode, balancedBroadcast bool) string {
	if balancedBroadcast {
		return "ClownfishBalance"
	}
	return tcProtocolLabel(tcMode)
}

func (c *CommitAndJumpClownfish) tcProposalActionReady(view int) bool {
	c.Lock.RLock()
	defer c.Lock.RUnlock()
	ready := c.tcProposalReadyLocked(view)
	return ready
}
