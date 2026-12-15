package node

import (
	"fmt"
	"time"

	"clownfish/src/consensus/component"
)

// ValidateByzantineConfig checks role assignments and incompatible faults.
func (c NodeConfig) ValidateByzantineConfig() error {
	if err := c.ValidateRoundSyncMode(); err != nil {
		return err
	}
	if c.PrimaryFetchRetryMS < 0 {
		return fmt.Errorf("primary.fetchRetryMs cannot be negative")
	}
	if _, e := c.ActualThreshold(); e != nil {
		return e
	}
	if len(c.LeaderPermutation) > 0 {
		if e := component.ValidatePermutation(c.LeaderPermutation, c.N); e != nil {
			return e
		}
	}
	if e := c.Censorship.Validate(c.N); e != nil {
		return e
	}
	if !c.Censorship.Enabled && len(c.Censorship.Byzantine) == 0 {
		return nil
	}
	if c.N == 50 && c.F == 16 && (len(c.Censorship.Byzantine) != 16 || len(c.Censorship.Targets) != 16) {
		return fmt.Errorf("N50/F16 censorship requires exactly B16/T16/U18")
	}
	if c.DirectPayload() {
		return fmt.Errorf("censorship requires all workers active")
	}
	if c.CrashEnabled || len(c.CrashNodes) > 0 {
		return fmt.Errorf("Byzantine censorship requires crash disabled and no crash nodes")
	}
	if !isOrdinaryClownfish(c.Consensus) && c.Consensus != "sailfish" {
		return fmt.Errorf("censorship supports single-leader Clownfish or Sailfish only")
	}
	if len(c.Censorship.Byzantine) > c.F {
		return fmt.Errorf("Byzantine identities exceed F")
	}
	if c.LeaderRoleSchedule == nil && len(c.LeaderPermutation) != c.N {
		return fmt.Errorf("censorship requires a common complete leader permutation")
	}
	return nil
}

// Zero selects the default retry interval.
func (c NodeConfig) EffectivePrimaryFetchRetry() time.Duration {
	if c.PrimaryFetchRetryMS > 0 {
		return time.Duration(c.PrimaryFetchRetryMS) * time.Millisecond
	}
	return 300 * time.Millisecond
}
