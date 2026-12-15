// Package byzantine defines censorship roles.
package byzantine

import (
	"bytes"
	"encoding/json"
	"fmt"
)

type PrimaryMessageKind uint8

const (
	PrimaryMessageOther PrimaryMessageKind = iota
	PrimaryCBCPropose
	PrimaryCBCEcho
	PrimaryCBCCertificate
)

type Config struct {
	Enabled   bool  `json:"enabled"`
	Byzantine []int `json:"byzantine"`
	Targets   []int `json:"targets"`
}

// Reject unknown policy fields.
func (c *Config) UnmarshalJSON(data []byte) error {
	type plain Config
	var decoded plain
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&decoded); err != nil {
		return err
	}
	*c = Config(decoded)
	return nil
}

func contains(ids []int, id int) bool {
	for _, candidate := range ids {
		if candidate == id {
			return true
		}
	}
	return false
}

func (c Config) IsByzantine(id int) bool { return c.Enabled && contains(c.Byzantine, id) }
func (c Config) IsTarget(id int) bool    { return c.Enabled && contains(c.Targets, id) }

// Role labels also apply to control runs.
func (c Config) Role(id int) string {
	if contains(c.Byzantine, id) {
		return "B"
	}
	if contains(c.Targets, id) {
		return "T"
	}
	return "U"
}

func (c Config) IsHonestRole(id int) bool { return c.Role(id) != "B" }
func (c Config) Block(from, to int) bool  { return c.IsByzantine(from) && c.IsTarget(to) }

// AllowPrimaryMessage permits only CBC proposals from B to T during censorship.
func (c Config) AllowPrimaryMessage(from, to int, kind PrimaryMessageKind) bool {
	if !c.Block(from, to) {
		return true
	}
	return kind == PrimaryCBCPropose
}

func (c Config) Clone() Config {
	c.Byzantine = append([]int(nil), c.Byzantine...)
	c.Targets = append([]int(nil), c.Targets...)
	return c
}

func (c Config) Validate(n int) error {
	if !c.Enabled && len(c.Byzantine) == 0 && len(c.Targets) == 0 {
		return nil
	}
	if len(c.Byzantine) == 0 || len(c.Targets) == 0 {
		return fmt.Errorf("censorship requires nonempty fixed B and T")
	}
	seen := map[int]bool{}
	for _, ids := range [][]int{c.Byzantine, c.Targets} {
		for _, id := range ids {
			if id < 0 || id >= n || seen[id] {
				return fmt.Errorf("invalid or overlapping censorship identity %d", id)
			}
			seen[id] = true
		}
	}
	return nil
}
