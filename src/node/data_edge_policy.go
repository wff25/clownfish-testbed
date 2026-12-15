package node

import "clownfish/src/consensus/component"

// A nil policy allows one self edge. An explicit zero disables self edges.
func (c *NodeConfig) EffectiveDataEdgePolicy() component.DataEdgePolicy {
	if c.DataEdgePolicy == nil {
		return component.DefaultDataEdgePolicy()
	}
	return *c.DataEdgePolicy
}

func (c *NodeConfig) ValidateDataEdgePolicy() error {
	return component.ValidateDataEdgePolicy(c.EffectiveDataEdgePolicy())
}
