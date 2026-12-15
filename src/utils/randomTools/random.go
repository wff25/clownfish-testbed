package randomTools

import "math/rand/v2"

func NewRandom() *rand.Rand {
	return rand.New(rand.NewPCG(rand.Uint64(), rand.Uint64()))
}

func NewDataRandom(size int, random *rand.Rand) []byte {
	if random == nil {
		random = NewRandom()
	}
	data := make([]byte, 0)
	for range size {
		data = append(data, byte(random.Int()))
	}
	return data
}
