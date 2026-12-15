package hashTools

import "crypto/sha256"

func Sha256(data []byte) Hash {
	ans := sha256.Sum256(data)
	return ans[:]
}
