package component

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

const PermutationScheduleVersion = "sha256-counter-fisher-yates-v1"
const permutationPrefix = "permutation_rr;ids="

func ValidatePermutation(ids []int, n int) error {
	if len(ids) != n || n < 1 {
		return fmt.Errorf("leader permutation length %d differs from N=%d", len(ids), n)
	}
	seen := make([]bool, n)
	for _, id := range ids {
		if id < 0 || id >= n || seen[id] {
			return fmt.Errorf("invalid leader permutation identity %d", id)
		}
		seen[id] = true
	}
	return nil
}

// NewLeaderPermutation uses the same seed on every replica.
func NewLeaderPermutation(n int, seed int64) []int {
	if n < 1 {
		return nil
	}
	ids := make([]int, n)
	for i := range ids {
		ids[i] = i
	}
	var counter uint64
	draw := func(bound uint64) uint64 {
		for {
			var b [16]byte
			binary.BigEndian.PutUint64(b[:8], uint64(seed))
			binary.BigEndian.PutUint64(b[8:], counter)
			counter++
			h := sha256.Sum256(append([]byte(PermutationScheduleVersion+":"), b[:]...))
			v := binary.BigEndian.Uint64(h[:8])
			limit := uint64(0) - bound
			if v >= limit%bound {
				return v % bound
			}
		}
	}
	for i := n - 1; i > 0; i-- {
		j := int(draw(uint64(i + 1)))
		ids[i], ids[j] = ids[j], ids[i]
	}
	return ids
}

func PermutationHash(ids []int) string {
	b, _ := json.Marshal(ids)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func EncodePermutationLeaderSelection(ids []int) string { return permutationPrefix + joinInts(ids) }
func permutationLeaderForView(view, n int, mode string) (int, bool) {
	if !strings.HasPrefix(mode, permutationPrefix) {
		return 0, false
	}
	parts := strings.Split(strings.TrimPrefix(mode, permutationPrefix), ",")
	ids := make([]int, len(parts))
	for i, p := range parts {
		id, e := strconv.Atoi(p)
		if e != nil {
			return 0, false
		}
		ids[i] = id
	}
	if ValidatePermutation(ids, n) != nil {
		return 0, false
	}
	if view <= 0 {
		return ids[0], true
	}
	return ids[(view-1)%n], true
}
