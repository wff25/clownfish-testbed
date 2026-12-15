package node

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"clownfish/src/byzantine"
	"clownfish/src/consensus/component"
	"clownfish/src/utils/serialize"
	thressign "clownfish/src/utils/thresSign"
	"clownfish/src/worker"
)

type NodeConfig struct {
	RoundSyncMode       string                     `json:"clownfish.roundSyncMode,omitempty"`
	Censorship          byzantine.Config           `json:"byzantine,omitempty"`
	LeaderPermutation   []int                      `json:"leader.permutation,omitempty"`
	LeaderRoleSchedule  *component.RoleCycleConfig `json:"leader.roleSchedule,omitempty"`
	ScheduleSeed        int64                      `json:"leader.scheduleSeed,omitempty"`
	PrimaryFetchRetryMS int                        `json:"primary.fetchRetryMs,omitempty"`
	DataEdgePolicy      *component.DataEdgePolicy  `json:"data_edge_policy,omitempty"`

	WorkloadMode string `json:"node.workloadMode,omitempty"`
	PayloadBytes int    `json:"node.payloadBytes,omitempty"`
	// LogLevel ranges from 0 (silent) to 6 (function tracing).
	LogLevel  int    `json:"logLevel"`
	OutputDir string `json:"outputDir"`
	DBFile    string `json:"dbFile"`

	N                                int    `json:"N"`
	F                                int    `json:"F"`
	Consensus                        string `json:"consensus"`
	StartTime                        int64  `json:"startTime"`    // unix timestamp in nanoseconds
	Timeout                          int    `json:"node.timeout"` // in milliseconds
	UniformTimeout                   bool   `json:"node.uniformTimeout,omitempty"`
	FastVoteTimeout                  int    `json:"node.fastVoteTimeout,omitempty"` // milliseconds (0 uses the protocol default)
	MultiLeaderCount                 int    `json:"node.multiLeaderCount,omitempty"`
	MultiLeaderMainBalancedBroadcast bool   `json:"node.multiLeaderMainBalancedBroadcast,omitempty"`
	Seed1                            int    `json:"node.seed1"`
	Seed2                            int    `json:"node.seed2"`

	CrashEnabled       bool  `json:"crash.enabled,omitempty"`
	CrashNodes         []int `json:"crash.nodes,omitempty"`
	CrashRegionNodeIDs []int `json:"crash.regionNodeIDs,omitempty"`
}

var NodeConfigDefault = NodeConfig{
	LogLevel:  3,
	OutputDir: "",
	DBFile:    "",

	N:                10,
	F:                3,
	Consensus:        "sailfish",
	StartTime:        0,
	Timeout:          3000,
	UniformTimeout:   false,
	FastVoteTimeout:  0,
	MultiLeaderCount: 0,
	Seed1:            1009989,
	Seed2:            2001999,
}

func NewConfig(file string) *NodeConfig {
	config := &NodeConfig{}
	if err := serialize.ReadJsonFromFile(file, config); err != nil {
		return nil
	}
	return config
}

func (c *NodeConfig) Save(file string) error {
	return serialize.WriteJsonToFile(file, c)
}

func (c *NodeConfig) IsAngelfishConsensus() bool {
	return strings.EqualFold(strings.TrimSpace(c.Consensus), "angelfish")
}

func ParseMultiLeaderCount(value string, f int) (int, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0, nil
	}
	upper := strings.ToUpper(value)
	switch upper {
	case "F":
		return f, nil
	case "2F":
		return 2 * f, nil
	}
	count, err := strconv.Atoi(value)
	if err != nil {
		return 0, fmt.Errorf("invalid multi leader count %q: %w", value, err)
	}
	return count, nil
}

func (c NodeConfig) ValidateMultiLeaderBroadcast() error {
	if c.MultiLeaderMainBalancedBroadcast && c.Consensus != "multi_clownfish" {
		return fmt.Errorf("node.multiLeaderMainBalancedBroadcast requires multi_clownfish, got %q", c.Consensus)
	}
	return nil
}

var supportedConsensus = map[string]struct{}{
	"angelfish":         {},
	"bullshark":         {},
	"clownfish":         {},
	"clownfish_tc":      {},
	"clownfish_balance": {},
	"multi_clownfish":   {},
	"multi_sailfish":    {},
	"sailfish":          {},
}

func ValidateConsensus(consensus string) error {
	name := strings.ToLower(strings.TrimSpace(consensus))
	if _, ok := supportedConsensus[name]; !ok {
		return fmt.Errorf("unknown consensus protocol %q", consensus)
	}
	return nil
}

func ProtocolLeaderForView(view int, n int, mode ...string) int {
	leaderMode := component.LeaderSelectionDefault
	if len(mode) > 0 {
		leaderMode = mode[0]
	}
	return component.ProtocolLeaderForView(view, n, leaderMode)
}

func (c NodeConfig) ActualThreshold() (int, error) {
	return thressign.Threshold(c.N, c.F)
}

func (c NodeConfig) EffectiveLeaderSelectionMode() string {
	if c.LeaderRoleSchedule != nil {
		mode, err := component.EncodeRoleCycleLeaderSelection(c.N, *c.LeaderRoleSchedule)
		if err != nil {
			return component.LeaderSelectionRoleCycle + ";invalid"
		}
		return mode
	}
	if len(c.LeaderPermutation) > 0 {
		return component.EncodePermutationLeaderSelection(c.LeaderPermutation)
	}
	if !c.CrashEnabled {
		return component.LeaderSelectionDefault
	}
	if len(c.CrashRegionNodeIDs) != c.N || c.N == 0 || len(c.CrashNodes) != c.F {
		return component.LeaderSelectionRegionEveryK + ";invalid"
	}
	return component.EncodeRegionEveryKLeaderSelection(c.CrashNodes, c.AliveNodes(), c.CrashRegionNodeIDs, 1, 3, slices.Max(c.CrashRegionNodeIDs)+1)
}

// ConfigureCrashes spreads F failures across regions in leader rotation order.
func (c *NodeConfig) ConfigureCrashes(regions []int) error {
	if !c.CrashEnabled {
		return nil
	}
	if _, err := c.ActualThreshold(); err != nil {
		return err
	}
	if len(regions) == 0 {
		// A standalone configGen run uses the five-region paper layout.
		regions = make([]int, c.N)
		for i := range regions {
			regions[i] = i * 5 / c.N
		}
	}
	if len(regions) != c.N {
		return fmt.Errorf("expected %d region assignments", c.N)
	}
	for _, r := range regions {
		if r < 0 || r >= c.N {
			return fmt.Errorf("invalid region %d", r)
		}
	}
	count := slices.Max(regions) + 1
	if c.F < count {
		return fmt.Errorf("need at least one failure in each of %d regions", count)
	}
	nodes := make([]int, 0, c.F)
	for r := 0; r < count; r++ {
		need := c.F / count
		if r < c.F%count {
			need++
		}
		for i, region := range regions {
			if r == region && need > 0 {
				nodes = append(nodes, i)
				need--
			}
		}
		if need != 0 {
			return fmt.Errorf("not enough replicas in region %d", r)
		}
	}
	slices.Sort(nodes)
	c.CrashNodes = nodes
	c.CrashRegionNodeIDs = slices.Clone(regions)
	return nil
}

func (c NodeConfig) IsCrashNode(id int) bool {
	if !c.CrashEnabled {
		return false
	}
	return slices.Contains(c.CrashNodes, id)
}

func (c NodeConfig) AliveNodes() []int {
	alive := make([]int, 0, c.N-len(c.CrashNodes))
	for i := 0; i < c.N; i++ {
		if !c.IsCrashNode(i) {
			alive = append(alive, i)
		}
	}
	return alive
}

// A direct payload may be empty.
func (c NodeConfig) DirectPayload() bool { return c.WorkloadMode == "direct_payload" }
func (c NodeConfig) ValidateWorkload(w worker.WorkerConfig) error {
	if w.StatsMode != "" && !strings.EqualFold(w.StatsMode, "target") && !strings.EqualFold(w.StatsMode, "timed") {
		return fmt.Errorf("unknown worker.statsMode %q", w.StatsMode)
	}
	if w.FetchRetryMS < 0 {
		return fmt.Errorf("worker.fetchRetryMs cannot be negative")
	}
	if c.Censorship.Enabled && (c.DirectPayload() || w.ArrivalRate != 100 || w.ProposeSize != 400) {
		return fmt.Errorf("censorship requires active workers at 100 tx/s, 256 bytes and 400 transactions per 100 ms batch")
	}

	switch c.WorkloadMode {
	case "", "worker":
		if c.PayloadBytes != 0 {
			return fmt.Errorf("node.payloadBytes requires node.workloadMode=direct_payload")
		}
		return nil
	case "direct_payload":
		if c.Consensus != "sailfish" && c.Consensus != "clownfish" && c.Consensus != "clownfish_tc" && c.Consensus != "clownfish_balance" {
			return fmt.Errorf("direct_payload supports sailfish, clownfish, clownfish_tc, clownfish_balance only")
		}
		if c.PayloadBytes != 0 && c.PayloadBytes != 8192 && c.PayloadBytes != 65536 {
			return fmt.Errorf("direct payloadBytes must be 0, 8192 or 65536")
		}
		if w.ArrivalRate != 0 || w.StatsMode != "timed" || w.StatsWarmupRounds < 0 || w.StatsDurationSec <= 0 {
			return fmt.Errorf("direct_payload requires arrivalRate=0, timed stats, positive stats duration and nonnegative warmup")
		}
		return nil
	default:
		return fmt.Errorf("unknown node.workloadMode %q", c.WorkloadMode)
	}
}
