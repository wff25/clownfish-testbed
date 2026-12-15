package component

import (
	"encoding/json"
	"fmt"
)

// DataEdgePolicy controls local edge selection only.
type DataEdgePolicy struct {
	SelfCap   int `json:"self_cap"`
	RandomCap int `json:"random_cap"`
}

func DefaultDataEdgePolicy() DataEdgePolicy {
	return DataEdgePolicy{SelfCap: 1, RandomCap: 0}
}

func ValidateDataEdgePolicy(policy DataEdgePolicy) error {
	if policy.SelfCap != 0 && policy.SelfCap != 1 {
		return fmt.Errorf("data_edge_policy.self_cap=%d: must be 0 or 1", policy.SelfCap)
	}
	if policy.RandomCap != 0 && policy.RandomCap != 3 {
		return fmt.Errorf("data_edge_policy.random_cap=%d: must be 0 or 3", policy.RandomCap)
	}
	return nil
}

func (policy *DataEdgePolicy) UnmarshalJSON(data []byte) error {
	type plain DataEdgePolicy
	value := plain(DefaultDataEdgePolicy())
	if err := json.Unmarshal(data, &value); err != nil {
		return err
	}
	if err := ValidateDataEdgePolicy(DataEdgePolicy(value)); err != nil {
		return err
	}
	*policy = DataEdgePolicy(value)
	return nil
}
