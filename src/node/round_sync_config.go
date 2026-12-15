package node

import (
	"bytes"
	"encoding/json"
	"fmt"

	"clownfish/src/consensus/component"
)

func (c NodeConfig) EffectiveRoundSyncMode() string {
	if c.RoundSyncMode == "" {
		return "basic"
	}
	return c.RoundSyncMode
}

func (c NodeConfig) ValidateRoundSyncMode() error {
	if c.LeaderRoleSchedule != nil {
		if len(c.LeaderPermutation) > 0 || c.CrashEnabled || len(c.CrashNodes) > 0 {
			return fmt.Errorf("role schedule cannot mix permutation or crash selectors")
		}
		if !isOrdinaryClownfish(c.Consensus) && c.Consensus != "sailfish" {
			return fmt.Errorf("role schedule supports single-leader CF/SF only")
		}
		if _, err := component.BuildRoleCycleSchedule(c.N, *c.LeaderRoleSchedule); err != nil {
			return err
		}
		for _, row := range []struct {
			role string
			ids  []int
		}{{"B", c.Censorship.Byzantine}, {"T", c.Censorship.Targets}} {
			want := c.LeaderRoleSchedule.Roles[row.role]
			if len(want) != len(row.ids) {
				return fmt.Errorf("role schedule and byzantine labels differ")
			}
			seen := make(map[int]bool, len(want))
			for _, id := range want {
				seen[id] = true
			}
			for _, id := range row.ids {
				if !seen[id] {
					return fmt.Errorf("role schedule and byzantine labels differ")
				}
			}
		}
	}
	switch c.EffectiveRoundSyncMode() {
	case "basic":
	case "newround_prev_round", "newround_off":
		if !isOrdinaryClownfish(c.Consensus) {
			return fmt.Errorf("%s supports ordinary single-leader Clownfish only", c.EffectiveRoundSyncMode())
		}
	default:
		return fmt.Errorf("unsupported clownfish.roundSyncMode %q", c.RoundSyncMode)
	}
	return nil
}

// Reject unknown options before starting any protocol.
func (c *NodeConfig) UnmarshalJSON(data []byte) error {
	type plain NodeConfig
	var value plain
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&value); err != nil {
		return err
	}
	*c = NodeConfig(value)
	return c.ValidateRoundSyncMode()
}
