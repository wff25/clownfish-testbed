package dag

import "clownfish/src/consensus/component"

// These settings determine ordering availability.
type orderingAvailabilityPolicy struct {
	strict bool
	leader string
	tc     bool
}

func (c *CommitAndJumpClownfish) orderingAvailabilityPolicyLocked() orderingAvailabilityPolicy {
	return orderingAvailabilityPolicy{strict: c.censorship.Enabled, leader: c.leaderSelection, tc: c.tcMode}
}

func mergeOrderingAvailable(original, ready []string) []string {
	if len(ready) == 0 {
		return original
	}
	seen := make(map[string]bool, len(original)+len(ready))
	for _, n := range original {
		seen[n] = true
	}
	for _, n := range ready {
		if !seen[n] {
			original = append(original, n)
			seen[n] = true
		}
	}
	return original
}

// Caller holds c.Lock and supplies an authenticated vertex.
func (c *CommitAndJumpClownfish) promoteOrderingAvailableLocked(name string) []string {
	digest := c.Graph.NodeDigests[name]
	if digest == nil {
		return nil
	}
	key := newValidationKey(name, digest.NodeHash)
	if _, ok := c.validatedNodeQC[key]; !ok {
		return nil
	}
	if _, ok := c.validatedRefNode[key]; !ok {
		return nil
	}
	if digest == nil || c.orderingAvailable.HasCandidate(name, digest.NodeHash) {
		return nil
	}
	vertex, err := c.orderingVertexLocked(name)
	if err != nil {
		return nil
	} // Admission requires a complete, valid vertex.
	ready, _ := c.orderingAvailable.Admit(vertex)
	for _, available := range ready {
		c.Graph.indexEdgeAvailable(available)
	}
	return ready
}

func (c *CommitAndJumpClownfish) ensureOrderingAvailableLocked() []string {
	policy := c.orderingAvailabilityPolicyLocked()
	if c.orderingAvailable != nil && c.orderingPolicy == policy {
		return nil
	}
	c.orderingPolicy = policy
	c.orderingAvailable = component.NewAvailableOrderingView()
	c.Graph.resetEdgeAvailability()
	var ready []string
	// Rebuild at startup or when the ordering policy changes.
	for name := range c.Graph.Node {
		ready = append(ready, c.promoteOrderingAvailableLocked(name)...)
	}
	return ready
}

func (c *CommitAndJumpClownfish) admitOrderingAvailableLocked(name string) []string {
	ready := c.ensureOrderingAvailableLocked()
	return mergeOrderingAvailable(ready, c.promoteOrderingAvailableLocked(name))
}
