package dag

import (
	"math/rand"
	"sort"
)

func AngelfishProposerSet(view int, n int) map[int]bool {
	result := make(map[int]bool)
	if n <= 0 {
		return result
	}
	count := 2 * n / 5
	nodes := make([]int, n)
	for i := 0; i < n; i++ {
		nodes[i] = i
	}
	r := rand.New(rand.NewSource(int64(view)))
	r.Shuffle(len(nodes), func(i, j int) {
		nodes[i], nodes[j] = nodes[j], nodes[i]
	})
	for i := 0; i < count; i++ {
		result[nodes[i]] = true
	}
	return result
}

func AngelfishExpectedProposerCount(view int, n int, leaderSelection string) int {
	proposers := AngelfishProposerSet(view, n)
	if n <= 0 {
		return 0
	}
	proposers[LeaderForView(view, n, leaderSelection)] = true
	return len(proposers)
}

func AngelfishActiveProposersForView(view int, n int, leaderSelection string) []int {
	proposers := AngelfishProposerSet(view, n)
	if n > 0 {
		proposers[LeaderForView(view, n, leaderSelection)] = true
	}
	active := make([]int, 0, len(proposers))
	for id := range proposers {
		active = append(active, id)
	}
	sort.Ints(active)
	return active
}

func AngelfishWillPropose(view int, nodeID int, n int, leaderSelection string) bool {
	if n <= 0 {
		return false
	}
	if nodeID == LeaderForView(view, n, leaderSelection) {
		return true
	}
	return AngelfishProposerSet(view, n)[nodeID]
}
