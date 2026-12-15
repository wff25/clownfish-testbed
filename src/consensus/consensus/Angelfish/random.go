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
