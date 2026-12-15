package main

import (
	"fmt"

	"clownfish/src/consensus/component"
	"clownfish/src/utils/serialize"
)

type FrozenSchedule struct {
	Seed        int64  `json:"seed"`
	Permutation []int  `json:"permutation"`
	SHA256      string `json:"sha256"`
}

func loadFrozenSchedule(path string, n int) (FrozenSchedule, error) {
	var s FrozenSchedule
	if e := serialize.ReadJsonFromFile(path, &s); e != nil {
		return s, e
	}
	if e := component.ValidatePermutation(s.Permutation, n); e != nil {
		return s, e
	}
	if s.SHA256 == "" || s.SHA256 != component.PermutationHash(s.Permutation) {
		return s, fmt.Errorf("frozen leader permutation hash mismatch")
	}
	return s, nil
}
