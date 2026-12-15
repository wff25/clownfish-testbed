package dag

import "sort"

const TargetedVotingStrategy = "previous-BU-then-historic-B-then-U-v1"

// newestLeaderBefore clones only the selected QC.
func (s *VerifiedCertStore) newestLeaderBefore(view int, anchor func(int) int, accept func(int, int) bool) *NodeRef {
	if s == nil {
		return nil
	}
	s.lock.RLock()
	defer s.lock.RUnlock()
	for i := sort.SearchInts(s.verifiedRounds, view) - 1; i >= 0; i-- {
		round := s.verifiedRounds[i]
		source := anchor(round)
		if qc := s.roundQCs[round][source]; qc != nil && qc.NodeId == GetCBCName(round, source) && accept(round, source) {
			return NewNodeRef(qc.NodeId, cloneHash(qc.NodeHash), qc)
		}
	}
	return nil
}

// An eligible leader stays valid if preferences change.
func (c *CommitAndJumpClownfish) targetedLeaderEdgeLocked(view int) (*NodeRef, string) {
	if view <= 1 {
		return nil, "no_legal_nonT"
	}
	previous := view - 1
	blocked := false
	if !c.censorship.IsTarget(c.GetAnchor(previous)) {
		if qc, ok := c.certStore.GetVerifiedInstance(GetCBCName(previous, c.GetAnchor(previous))); ok {
			if !c.SentNoVote[previous] {
				reason := "previous_U"
				if c.censorship.IsByzantine(c.GetAnchor(previous)) {
					reason = "previous_B"
				}
				return NewNodeRef(qc.NodeId, qc.NodeHash, qc), reason
			}
			blocked = true
		}
	}
	for _, role := range []string{"B", "U"} {
		ref := c.certStore.newestLeaderBefore(view, c.GetAnchor, func(round, source int) bool {
			if round < c.fastVoteLeaderRound || c.censorship.Role(source) != role {
				return false
			}
			if c.SentNoVote[round] {
				blocked = true
				return false
			}
			return true
		})
		if ref != nil {
			return ref, c.targetedReferenceReasonLocked(view, ref)
		}
	}
	if blocked {
		return nil, "novote_conflict"
	}
	return nil, "no_legal_nonT"
}

func (c *CommitAndJumpClownfish) targetedReferenceReasonLocked(view int, ref *NodeRef) string {
	_, round, source, _ := ExtractName(ref.NodeId)
	if round == view-1 {
		if c.censorship.IsByzantine(source) {
			return "previous_B"
		}
		return "previous_U"
	}
	if c.SentNoVote[view-1] {
		return "novote_conflict"
	}
	if !c.censorship.IsByzantine(source) {
		return "fallback_U"
	}
	if c.censorship.IsTarget(c.GetAnchor(view - 1)) {
		return "target_previous_fallback_B"
	}
	return "previous_not_known_fallback_B"
}

// The send path still verifies the QC under lock.
func (c *CommitAndJumpClownfish) legalTargetedLeaderIdentityLocked(view int, ref *NodeRef) bool {
	if ref == nil {
		return false
	}
	kind, round, source, err := ExtractName(ref.NodeId)
	return err == nil && kind == "cbc" && round > 0 && round < view &&
		ref.NodeId == GetCBCName(round, source) && source == c.GetAnchor(round) &&
		!c.censorship.IsTarget(source) && !c.SentNoVote[round]
}
