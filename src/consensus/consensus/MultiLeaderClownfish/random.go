package dag

import (
	"math/rand"

	"clownfish/src/consensus/component"
)

func ReproducibleRandomWithSeed(input, n int) int {
	if n <= 0 {
		return 0
	}

	r := rand.New(rand.NewSource(int64(input)))

	return r.Intn(n)
}

func LeaderForView(view int, n int, mode string) int {
	return component.ProtocolLeaderForView(view, n, mode)
}

func orderedLeadersForView(view int, n int, count int, mode string) []int {
	if n <= 0 || count <= 0 {
		return nil
	}
	if count > n {
		count = n
	}
	main := LeaderForView(view, n, mode)
	leaders := make([]int, 0, count)
	for offset := 0; offset < n && len(leaders) < count; offset++ {
		leaders = append(leaders, (main+offset)%n)
	}
	return leaders
}
