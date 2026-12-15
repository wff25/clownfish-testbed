package component

import (
	"math/rand"
	"sort"
	"strconv"
	"strings"
)

const (
	LeaderSelectionDefault      = "default"
	LeaderSelectionRoundRobin   = "round_robin"
	LeaderSelectionRegionEveryK = "region_every_k"

	RegionEveryKNonFailureLeaderRule = "sortedAliveNodes[nonFailureIndex % len(sortedAliveNodes)]"
)

func NormalizeLeaderSelectionMode(mode string) string {
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(mode)), LeaderSelectionRoleCycle+";") {
		return strings.TrimSpace(mode)
	}
	mode = strings.ToLower(strings.TrimSpace(mode))
	switch mode {
	case "", LeaderSelectionDefault:
		return LeaderSelectionDefault
	case LeaderSelectionRoundRobin:
		return LeaderSelectionRoundRobin
	case LeaderSelectionRegionEveryK:
		return LeaderSelectionRegionEveryK
	default:
		if strings.HasPrefix(mode, LeaderSelectionRegionEveryK+";") {
			return mode
		}
		return mode
	}
}

func ProtocolLeaderForView(view int, n int, mode string) int {
	if leader, ok := roleCycleLeaderForView(view, n, mode); ok {
		return leader
	}
	if leader, ok := permutationLeaderForView(view, n, mode); ok {
		return leader
	}
	if n <= 0 {
		return 0
	}
	switch NormalizeLeaderSelectionMode(mode) {
	case LeaderSelectionRoundRobin:
		if view <= 0 {
			return 0
		}
		return (view - 1) % n
	case LeaderSelectionRegionEveryK:
		return defaultLeaderForView(view, n)
	default:
		normalized := NormalizeLeaderSelectionMode(mode)
		if strings.HasPrefix(normalized, LeaderSelectionRegionEveryK+";") {
			if leader, ok := regionEveryKLeaderForView(view, n, normalized); ok {
				return leader
			}
		}
		return defaultLeaderForView(view, n)
	}
}

func defaultLeaderForView(view int, n int) int {
	r := rand.New(rand.NewSource(int64(view)))
	return r.Intn(n)
}

func EncodeRegionEveryKLeaderSelection(crashNodes, aliveNodes, nodeRegionIDs []int, failureStartView, failureInterval, regionCount int) string {
	if failureStartView <= 0 {
		failureStartView = 1
	}
	if failureInterval <= 0 {
		failureInterval = 3
	}
	if regionCount <= 0 {
		regionCount = 5
	}
	return LeaderSelectionRegionEveryK +
		";start=" + strconv.Itoa(failureStartView) +
		";interval=" + strconv.Itoa(failureInterval) +
		";regions=" + strconv.Itoa(regionCount) +
		";crashed=" + joinInts(crashNodes) +
		";alive=" + joinInts(aliveNodes) +
		";node_regions=" + joinInts(nodeRegionIDs)
}

func IsRegionEveryKFailureView(view, failureStartView, failureInterval int) bool {
	if failureStartView <= 0 {
		failureStartView = 1
	}
	if failureInterval <= 0 {
		failureInterval = 3
	}
	return view >= failureStartView && (view-failureStartView)%failureInterval == 0
}

func RegionEveryKFailureIndex(view, failureStartView, failureInterval int) int {
	if !IsRegionEveryKFailureView(view, failureStartView, failureInterval) {
		return -1
	}
	if failureStartView <= 0 {
		failureStartView = 1
	}
	if failureInterval <= 0 {
		failureInterval = 3
	}
	return (view - failureStartView) / failureInterval
}

func regionEveryKLeaderForView(view int, n int, encoded string) (int, bool) {
	cfg := parseRegionEveryKMode(encoded)
	if cfg.regionCount <= 0 || cfg.failureInterval <= 0 || len(cfg.nodeRegionIDs) < n {
		return 0, false
	}
	if IsRegionEveryKFailureView(view, cfg.failureStartView, cfg.failureInterval) {
		failureIndex := RegionEveryKFailureIndex(view, cfg.failureStartView, cfg.failureInterval)
		targetRegion := failureIndex % cfg.regionCount
		nodes := make([]int, 0)
		crashed := intSet(cfg.crashNodes)
		for nodeID := 0; nodeID < n && nodeID < len(cfg.nodeRegionIDs); nodeID++ {
			if cfg.nodeRegionIDs[nodeID] == targetRegion && crashed[nodeID] {
				nodes = append(nodes, nodeID)
			}
		}
		sort.Ints(nodes)
		if len(nodes) == 0 {
			return 0, false
		}
		regionCycle := failureIndex / cfg.regionCount
		return nodes[regionCycle%len(nodes)], true
	}
	alive := append([]int(nil), cfg.aliveNodes...)
	sort.Ints(alive)
	if len(alive) == 0 {
		return 0, false
	}
	nonFailureIndex := 0
	for v := 1; v < view; v++ {
		if !IsRegionEveryKFailureView(v, cfg.failureStartView, cfg.failureInterval) {
			nonFailureIndex++
		}
	}
	return alive[nonFailureIndex%len(alive)], true
}

type regionEveryKMode struct {
	failureStartView int
	failureInterval  int
	regionCount      int
	crashNodes       []int
	aliveNodes       []int
	nodeRegionIDs    []int
}

func parseRegionEveryKMode(encoded string) regionEveryKMode {
	cfg := regionEveryKMode{failureStartView: 1, failureInterval: 3, regionCount: 5}
	parts := strings.Split(encoded, ";")
	for _, part := range parts[1:] {
		key, value, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		switch key {
		case "start":
			if parsed, err := strconv.Atoi(value); err == nil {
				cfg.failureStartView = parsed
			}
		case "interval":
			if parsed, err := strconv.Atoi(value); err == nil {
				cfg.failureInterval = parsed
			}
		case "regions":
			if parsed, err := strconv.Atoi(value); err == nil {
				cfg.regionCount = parsed
			}
		case "crashed":
			cfg.crashNodes = splitInts(value)
		case "alive":
			cfg.aliveNodes = splitInts(value)
		case "node_regions":
			cfg.nodeRegionIDs = splitInts(value)
		}
	}
	return cfg
}

func joinInts(values []int) string {
	if len(values) == 0 {
		return ""
	}
	parts := make([]string, len(values))
	for i, value := range values {
		parts[i] = strconv.Itoa(value)
	}
	return strings.Join(parts, ",")
}

func splitInts(value string) []int {
	if strings.TrimSpace(value) == "" {
		return nil
	}
	parts := strings.Split(value, ",")
	values := make([]int, 0, len(parts))
	for _, part := range parts {
		parsed, err := strconv.Atoi(strings.TrimSpace(part))
		if err != nil {
			continue
		}
		values = append(values, parsed)
	}
	return values
}

func intSet(values []int) map[int]bool {
	set := make(map[int]bool, len(values))
	for _, value := range values {
		set[value] = true
	}
	return set
}
