package hashTools

import (
	"bytes"
	"encoding/hex"
	"log"
)

type Hash []byte

func NewHashFromString(num string) Hash {
	if num[:2] == "0x" {
		num = num[2:]
	}
	bytes, err := hex.DecodeString(num)
	if err != nil {
		log.Panic("Invalid hex string:", num, err)
	}
	return bytes
}

func (lhs Hash) Equal(rhs Hash) bool {
	return bytes.Equal(lhs, rhs)
}

func (lhs Hash) Less(rhs Hash) bool {
	if len(lhs) != len(rhs) {
		return len(lhs) < len(rhs)
	}
	for i := range lhs {
		if lhs[i] != rhs[i] {
			return lhs[i] < rhs[i]
		}
	}
	return false
}

func (num Hash) String() string {
	return "0x" + hex.EncodeToString(num)
}
