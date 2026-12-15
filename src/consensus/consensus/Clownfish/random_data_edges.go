package dag

import (
	"crypto/sha256"
	"encoding/binary"
	"math/rand/v2"
	"time"
)

// randomDataPermutation uses a separate stream per replica and round.
func randomDataPermutation(seed int64, self, round, count int) []int {
	h := sha256.New()
	h.Write([]byte("Clownfish/random-data-edges/v1\x00"))
	var encoded [24]byte
	binary.BigEndian.PutUint64(encoded[:8], uint64(seed))
	binary.BigEndian.PutUint64(encoded[8:16], uint64(self))
	binary.BigEndian.PutUint64(encoded[16:], uint64(round))
	h.Write(encoded[:])
	digest := h.Sum(nil)
	rng := rand.New(rand.NewPCG(binary.BigEndian.Uint64(digest[:8]), binary.BigEndian.Uint64(digest[8:16])))
	return rng.Perm(count)
}

func (c *CommitAndJumpClownfish) setRandomEdgesLocked(node *NodeClownfish, view, self int) {
	if node == nil {
		return
	}
	node.RandomEdges = nil
	policy := c.dataEdgePolicyLocked()
	started := time.Now()
	stats := optionalEdgeSelectionStats{Cap: policy.RandomCap, Recorded: true}
	defer func() { stats.ElapsedNS = time.Since(started).Nanoseconds(); node.dataEdgeSelection.Random = stats }()
	if policy.RandomCap == 0 || view <= 1 || self == c.GetAnchor(view) || !c.censorship.IsHonestRole(self) {
		return
	}
	direct := make(map[string]bool)
	for _, ref := range node.GetEdge() {
		if ref != nil {
			direct[ref.NodeId] = true
		}
	}
	selected, considered, available, covered := c.certStore.randomDataQCs(view, self, c.n, policy.RandomCap, direct)
	stats.Considered, stats.Available, stats.CoveredSkipped = considered, available, covered
	stats.Work.Candidates = uint64(considered)
	for _, qc := range selected {
		node.RandomEdges = append(node.RandomEdges, NewNodeRef(qc.NodeId, qc.NodeHash, qc))
		stats.SelectedAges = append(stats.SelectedAges, 1)
	}
	stats.Selected = len(node.RandomEdges)
	stats.CapFilled = stats.Selected == policy.RandomCap
}

// Clone only the selected QCs under the store lock.
func (s *VerifiedCertStore) randomDataQCs(view, self, n, cap int, direct map[string]bool) (selected []*QC, considered, available, covered int) {
	if s == nil || view <= 1 || cap <= 0 {
		return
	}
	s.lock.RLock()
	defer s.lock.RUnlock()
	candidates := make([]*QC, 0, n)
	for proposer := 0; proposer < n; proposer++ {
		qc := s.roundQCs[view-1][proposer]
		if qc == nil {
			continue
		}
		considered++
		if proposer == self || qc.NodeId != GetCBCName(view-1, proposer) {
			continue
		}
		if direct[qc.NodeId] {
			covered++
			continue
		}
		candidates = append(candidates, qc)
	}
	available = len(candidates)
	for _, index := range randomDataPermutation(20261110, self, view, len(candidates)) {
		if len(selected) >= cap {
			break
		}
		selected = append(selected, cloneQC(candidates[index]))
	}
	return
}
