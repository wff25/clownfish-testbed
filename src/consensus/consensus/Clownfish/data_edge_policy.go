package dag

import "clownfish/src/consensus/component"

type optionalEdgeSelectionStats struct {
	Recorded                             bool
	ElapsedNS                            int64
	Cap, Available, Considered, Selected int
	SelectedAges                         []int
	CoveredSkipped                       int
	CapFilled                            bool
	Work                                 component.EdgeSelectionWork
}

// Selection statistics stay local.
type dataEdgeSelectionStats struct {
	Self, Random optionalEdgeSelectionStats
}

func (dag *Clownfish) SetDataEdgePolicy(policy component.DataEdgePolicy) error {
	return dag.cjStrategy.SetDataEdgePolicy(policy)
}

func (c *CommitAndJumpClownfish) SetDataEdgePolicy(policy component.DataEdgePolicy) error {
	if err := component.ValidateDataEdgePolicy(policy); err != nil {
		return err
	}
	c.Lock.Lock()
	defer c.Lock.Unlock()
	c.dataEdgePolicy = policy
	c.dataEdgePolicySet = true
	return nil
}

func (c *CommitAndJumpClownfish) dataEdgePolicyLocked() component.DataEdgePolicy {
	if !c.dataEdgePolicySet {
		return component.DefaultDataEdgePolicy()
	}
	return c.dataEdgePolicy
}
