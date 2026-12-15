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

func IsBullsharkAnchorRound(view int) bool {
	return view > 0 && view%2 == 1
}

func IsBullsharkLeaderVertex(view int, proposer int, n int) bool {
	return IsBullsharkAnchorRound(view) && proposer == ReproducibleRandomWithSeed(view, n)
}

func IsBullsharkLeaderVertexWithMode(view int, proposer int, n int, mode string) bool {
	return IsBullsharkAnchorRound(view) && proposer == LeaderForView(view, n, mode)
}
