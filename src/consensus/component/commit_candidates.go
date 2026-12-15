package component

import "slices"

// CommitCandidates includes older anchors released by this event.
func CommitCandidates(view int, released []string, parse func(string) (string, int, int, error), anchor func(int) int) []int {
	rounds := []int{view - 1, view}
	for _, name := range released {
		kind, round, source, err := parse(name)
		if err == nil && kind == "cbc" && round != view && round != view-1 && source == anchor(round) {
			rounds = append(rounds, round)
		}
	}
	if len(rounds) > 2 {
		slices.Sort(rounds)
		rounds = slices.Compact(rounds)
	}
	return rounds
}
