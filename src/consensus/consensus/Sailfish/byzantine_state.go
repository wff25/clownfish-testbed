package dag

import (
	"bytes"
	"errors"
	"fmt"
	"sort"

	"clownfish/src/byzantine"
)

func (dag *Sailfish) SetCensorship(cfg byzantine.Config) *Sailfish {
	dag.censorship = cfg.Clone()
	dag.network.context.censorship = cfg.Clone()
	dag.cjStrategy.Lock.Lock()
	dag.cjStrategy.censorship = cfg.Clone()
	dag.cjStrategy.selfID = dag.network.I()
	dag.cjStrategy.Lock.Unlock()
	return dag
}

func validateSailfishVertex(name string, node *NodeSailfish, n, f int, mode string, strict bool) error {
	kind, round, proposer, err := ExtractName(name)
	if node == nil || err != nil || kind != "cbc" || round < 1 || proposer < 0 || proposer >= n || GetCBCName(round, proposer) != name {
		return errors.New("SF invalid vertex instance")
	}
	seen := map[int]bool{}
	hasLeader := false
	for _, ref := range node.GetEdge() {
		if ref == nil {
			return errors.New("SF nil reference")
		}
		rk, rr, rp, re := ExtractName(ref.NodeId)
		if re != nil || rk != "cbc" || rr < 1 || rr >= round || rp < 0 || rp >= n || GetCBCName(rr, rp) != ref.NodeId {
			return errors.New("SF reference must name earlier committee vertex")
		}
	}
	previousLeader := -1
	for _, ref := range node.StrongEdge {
		_, rr, rp, _ := ExtractName(ref.NodeId)
		if rr != round-1 || seen[rp] {
			return errors.New("SF strong references require distinct previous-round sources")
		}
		seen[rp] = true
		if previousLeader < 0 {
			previousLeader = LeaderForView(round-1, n, mode)
		}
		if rp == previousLeader {
			hasLeader = true
		}
	}
	if strict && round > 1 {
		if len(seen) < n-f {
			return fmt.Errorf("SF strong quorum %d < %d", len(seen), n-f)
		}
		mandatory := node.TC == nil || proposer == LeaderForView(round, n, mode) && node.NVC == nil
		if mandatory && !hasLeader {
			return errors.New("SF missing mandatory previous leader")
		}
		if !hasLeader && proposer == LeaderForView(round, n, mode) && (node.TC == nil || node.NVC == nil) {
			return errors.New("SF leader omission requires TC and NVC")
		}
	}
	return nil
}

func (c *CommitAndJumpSailfish) BuildNode(view, self int, payload []byte) (*NodeSailfish, error) {
	c.Lock.Lock()
	defer c.Lock.Unlock()
	if view == 1 {
		return newNodeSailfish(nil, nil, nil, nil, payload), nil
	}
	previous := view - 1
	tc, nvc := c.TCs[previous], c.NVCs[previous]
	leader := c.GetAnchor(previous)
	mandatory := tc == nil || self == c.GetAnchor(view) && nvc == nil
	if mandatory && c.SentNoVote[previous] {
		return nil, errors.New("SF NoVote forbids mandatory ordinary vote; await NVC")
	}
	refs := c.readinessRefsLocked(previous)
	sort.Slice(refs, func(i, j int) bool {
		_, _, a, _ := ExtractName(refs[i].NodeId)
		_, _, b, _ := ExtractName(refs[j].NodeId)
		return a < b
	})
	chosen := make([]*NodeRef, 0, c.n-c.f)
	used := map[int]bool{}
	if mandatory {
		for _, ref := range refs {
			_, _, source, _ := ExtractName(ref.NodeId)
			if source == leader {
				chosen = append(chosen, ref)
				used[source] = true
				break
			}
		}
		if !used[leader] {
			return nil, errors.New("SF mandatory previous leader unavailable")
		}
	}
	// Skipping the previous leader requires a verified TC.
	attack := c.censorship.IsByzantine(self)
	// Only the censorship strategy stops at the minimum quorum.
	for pass := 0; pass < 2; pass++ {
		for _, ref := range refs {
			_, _, source, _ := ExtractName(ref.NodeId)
			if used[source] || (attack && len(chosen) >= c.n-c.f) || source == leader && c.SentNoVote[previous] {
				continue
			}
			target := attack && c.censorship.IsTarget(source)
			if (pass == 0 && target) || (pass == 1 && !target) {
				continue
			}
			if source == leader && tc != nil && attack && c.censorship.IsHonestRole(leader) && !mandatory {
				continue
			}
			used[source] = true
			chosen = append(chosen, ref)
		}
	}
	if len(chosen) < c.n-c.f {
		// A target leader remains eligible unless we sent NoVote.
		if !c.SentNoVote[previous] {
			for _, ref := range refs {
				_, _, source, _ := ExtractName(ref.NodeId)
				if !used[source] && len(chosen) < c.n-c.f {
					chosen = append(chosen, ref)
					used[source] = true
				}
			}
		}
	}
	if len(chosen) < c.n-c.f {
		return nil, errors.New("SF insufficient legal available strong references")
	}
	weak := c.Graph.selectWeakEdges(chosen, view, c.f, c.censorship, self)
	return newNodeSailfish(chosen, weak, cloneQCBase(tc), cloneQCBase(nvc), payload), nil
}

// Reserve the promise under stateLock immediately before sending.
func (c *CommitAndJumpSailfish) reserveProposal(view int, node *NodeSailfish) bool {
	return c.trySendProposal(view, node, func() bool { return true })
}

func (c *CommitAndJumpSailfish) trySendProposal(view int, node *NodeSailfish, send func() bool) bool {
	c.Lock.Lock()
	defer c.Lock.Unlock()
	if node == nil {
		return false
	}
	if c.censorship.Enabled {
		if validateSailfishVertex(GetCBCName(view, c.selfID), node, c.n, c.f, c.leaderSelection, true) != nil {
			return false
		}
	}
	votes := false
	if view > 1 {
		for _, ref := range node.StrongEdge {
			if ref.NodeId == GetCBCName(view-1, c.GetAnchor(view-1)) {
				if c.SentNoVote[view-1] {
					return false
				}
				votes = true
			}
		}
	}
	if !send() {
		return false
	}
	if votes {
		c.SentVote[view-1] = true
	}
	return true
}

func (c *CommitAndJumpSailfish) reserveNoVote(round int) bool {
	return c.trySendNoVote(round, func() bool { return true })
}

func (c *CommitAndJumpSailfish) trySendNoVote(round int, send func() bool) bool {
	c.Lock.Lock()
	defer c.Lock.Unlock()
	if round < 1 || c.SentNoVote[round] || c.SentVote[round] || c.TCs[round] == nil || len(c.readinessRefsLocked(round)) < c.n-c.f || c.NVCs[round] != nil {
		return false
	}
	if !send() {
		return false
	}
	c.SentNoVote[round] = true
	return true
}

func (c *CommitAndJumpSailfish) installEmbeddedRecoveryLocked(name string, node *NodeSailfish) {
	_, round, _, _ := ExtractName(name)
	if round < 2 || c.thresSign == nil {
		return
	}
	for _, entry := range []struct {
		qc     *QCBase
		domain string
		dst    map[int]*QCBase
	}{{node.TC, GetTimeoutName(round - 1), c.TCs}, {node.NVC, GetNovoteName(round - 1), c.NVCs}} {
		if entry.qc != nil && bytes.Equal(entry.qc.BaseBytes, []byte(entry.domain)) && c.thresSign.VerifyRecoveryAt(entry.qc.BaseBytes, entry.qc.QC, "embedded_graph", "") == nil {
			entry.dst[round-1] = cloneQCBase(entry.qc)
		}
	}
}

func (c *CommitAndJumpSailfish) validateEmbeddedRecovery(name string, node *NodeSailfish) error {
	if node == nil {
		return errors.New("SF missing vertex")
	}
	_, round, _, _ := ExtractName(name)
	for _, entry := range []struct {
		qc     *QCBase
		domain string
	}{{node.TC, GetTimeoutName(round - 1)}, {node.NVC, GetNovoteName(round - 1)}} {
		if entry.qc != nil && (round < 2 || c.thresSign == nil || !bytes.Equal(entry.qc.BaseBytes, []byte(entry.domain)) || c.thresSign.VerifyRecoveryAt(entry.qc.BaseBytes, entry.qc.QC, "graph_embedded_validation", "") != nil) {
			return errors.New("SF invalid embedded recovery certificate")
		}
	}
	return nil
}
