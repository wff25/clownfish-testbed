package component

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
)

const LeaderSelectionRoleCycle = "role_cycle"
const RoleCyclePattern = "UTBUBBTUBTBB"
const RoleCyclePhaseOffset = 11
const RoleCycleAlgorithm = "role-prefix-fair-region-deficit-v1"

// Regions is indexed by replica ID.
type RoleCycleConfig struct {
	Pattern     string           `json:"pattern"`
	PhaseOffset int              `json:"phase_offset"`
	Roles       map[string][]int `json:"roles"`
	Regions     []string         `json:"regions"`
}

type LeaderScheduleEntry struct {
	Round         int    `json:"round"`
	CyclePosition int    `json:"cycle_position"`
	Role          string `json:"role"`
	LeaderID      int    `json:"leader_id"`
	Region        string `json:"region"`
}

type RoleCycleSchedule struct {
	Algorithm   string           `json:"algorithm"`
	Pattern     string           `json:"pattern"`
	PhaseOffset int              `json:"phase_offset"`
	Queues      map[string][]int `json:"queues"`
	Regions     []string         `json:"regions"`
	Hash        string           `json:"sha256"`
}

func BuildRoleCycleSchedule(n int, cfg RoleCycleConfig) (*RoleCycleSchedule, error) {
	if n < 3 || cfg.Pattern != RoleCyclePattern || cfg.PhaseOffset != RoleCyclePhaseOffset || len(cfg.Regions) != n || len(cfg.Roles) != 3 {
		return nil, fmt.Errorf("role schedule requires fixed pattern/offset and complete identity-region mapping")
	}
	seen := make(map[int]bool, n)
	s := &RoleCycleSchedule{Algorithm: RoleCycleAlgorithm, Pattern: cfg.Pattern, PhaseOffset: cfg.PhaseOffset, Queues: make(map[string][]int, 3), Regions: append([]string(nil), cfg.Regions...)}
	for _, role := range []string{"U", "T", "B"} {
		ids := append([]int(nil), cfg.Roles[role]...)
		if len(ids) == 0 {
			return nil, fmt.Errorf("role %s has no members", role)
		}
		byRegion := make(map[string][]int)
		for _, id := range ids {
			if id < 0 || id >= n || seen[id] || strings.TrimSpace(cfg.Regions[id]) == "" {
				return nil, fmt.Errorf("invalid role identity/region %d", id)
			}
			seen[id] = true
			byRegion[cfg.Regions[id]] = append(byRegion[cfg.Regions[id]], id)
		}
		regions := make([]string, 0, len(byRegion))
		for region := range byRegion {
			regions = append(regions, region)
			sort.Ints(byRegion[region])
		}
		sort.Strings(regions)
		used := make(map[string]int)
		last := ""
		for position := 0; position < len(ids); position++ {
			best, score := "", -1<<60
			other := false
			for _, region := range regions {
				if region != last && used[region] < len(byRegion[region]) {
					other = true
				}
			}
			for _, region := range regions {
				if used[region] == len(byRegion[region]) || other && region == last {
					continue
				}
				deficit := (position+1)*len(byRegion[region]) - used[region]*len(ids)
				if best == "" || deficit > score {
					best, score = region, deficit
				}
			}
			s.Queues[role] = append(s.Queues[role], byRegion[best][used[best]])
			used[best]++
			last = best
		}
	}
	if len(seen) != n {
		return nil, fmt.Errorf("roles must partition all committee identities")
	}
	canonical, _ := json.Marshal(s)
	hash := sha256.Sum256(canonical)
	s.Hash = hex.EncodeToString(hash[:])
	return s, nil
}

func (s *RoleCycleSchedule) Entry(round int) LeaderScheduleEntry {
	if round < 1 {
		return LeaderScheduleEntry{Round: round, LeaderID: -1}
	}
	position := (s.PhaseOffset + round - 1) % len(s.Pattern)
	role := string(s.Pattern[position])
	before := round - 1
	count := 0
	for i := 0; i < len(s.Pattern); i++ {
		if string(s.Pattern[(s.PhaseOffset+i)%len(s.Pattern)]) == role {
			count += before / len(s.Pattern)
		}
	}
	for i := 0; i < before%len(s.Pattern); i++ {
		if string(s.Pattern[(s.PhaseOffset+i)%len(s.Pattern)]) == role {
			count++
		}
	}
	leader := s.Queues[role][count%len(s.Queues[role])]
	return LeaderScheduleEntry{Round: round, CyclePosition: position, Role: role, LeaderID: leader, Region: s.Regions[leader]}
}

func (s *RoleCycleSchedule) Entries(rounds int) []LeaderScheduleEntry {
	rows := make([]LeaderScheduleEntry, 0, max(0, rounds))
	for round := 1; round <= rounds; round++ {
		rows = append(rows, s.Entry(round))
	}
	return rows
}

func EncodeRoleCycleLeaderSelection(n int, cfg RoleCycleConfig) (string, error) {
	if _, err := BuildRoleCycleSchedule(n, cfg); err != nil {
		return "", err
	}
	canonical, _ := json.Marshal(cfg)
	return LeaderSelectionRoleCycle + ";" + base64.RawURLEncoding.EncodeToString(canonical), nil
}

var roleCycleSelectors sync.Map

// Reject invalid role-cycle selectors.
func roleCycleLeaderForView(view, n int, mode string) (int, bool) {
	normalized := strings.ToLower(strings.TrimSpace(mode))
	if normalized == LeaderSelectionRoleCycle {
		return -1, true
	}
	if !strings.HasPrefix(normalized, LeaderSelectionRoleCycle+";") {
		return 0, false
	}
	key := fmt.Sprintf("%d/%s", n, mode)
	if cached, ok := roleCycleSelectors.Load(key); ok {
		return cached.(*RoleCycleSchedule).Entry(view).LeaderID, true
	}
	_, encoded, _ := strings.Cut(strings.TrimSpace(mode), ";")
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return -1, true
	}
	var cfg RoleCycleConfig
	if json.Unmarshal(raw, &cfg) != nil {
		return -1, true
	}
	s, err := BuildRoleCycleSchedule(n, cfg)
	if err != nil {
		return -1, true
	}
	actual, _ := roleCycleSelectors.LoadOrStore(key, s)
	return actual.(*RoleCycleSchedule).Entry(view).LeaderID, true
}
