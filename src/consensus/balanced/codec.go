package balanced

import (
	"bytes"
	"fmt"
	"sort"

	"storj.io/infectious"
)

const (
	maxOECVertexBytes = 16 << 20
	// MaxOECWireMessageBytes bounds a complete Balanced CBC message before decoding.
	MaxOECWireMessageBytes = maxOECVertexBytes + (1 << 20)
)

func maxOECShareBytes(k int) int {
	if k <= 0 {
		return 0
	}
	return (maxOECVertexBytes + k - 1) / k
}

// OECShare carries one Reed-Solomon fragment for Balanced multicast.
type OECShare struct {
	Number      int
	Data        []byte
	OriginalLen int
}

type OECCodec struct {
	n   int
	f   int
	k   int
	fec *infectious.FEC
}

func NewOECCodec(n, f int) (*OECCodec, error) {
	if f < 0 || n < 3*f+1 {
		return nil, fmt.Errorf("invalid Byzantine quorum parameters: n=%d f=%d", n, f)
	}
	k := f + 1
	fec, err := infectious.NewFEC(k, n)
	if err != nil {
		return nil, fmt.Errorf("create Reed-Solomon error-correction codec: %w", err)
	}
	return &OECCodec{n: n, f: f, k: k, fec: fec}, nil
}

func cloneOECShare(share OECShare) OECShare {
	return OECShare{
		Number:      share.Number,
		Data:        append([]byte(nil), share.Data...),
		OriginalLen: share.OriginalLen,
	}
}

func (c *OECCodec) Encode(data []byte) ([]OECShare, error) {
	if c == nil || c.fec == nil {
		return nil, fmt.Errorf("nil OEC codec")
	}
	if len(data) > maxOECVertexBytes {
		return nil, fmt.Errorf("OEC vertex is too large: got %d bytes, max %d", len(data), maxOECVertexBytes)
	}
	paddedLen := ((len(data) + c.k - 1) / c.k) * c.k
	if paddedLen == 0 {
		paddedLen = c.k
	}
	padded := make([]byte, paddedLen)
	copy(padded, data)
	shares := make([]OECShare, c.n)
	seen := make([]bool, c.n)
	if err := c.fec.Encode(padded, func(share infectious.Share) {
		if share.Number < 0 || share.Number >= c.n {
			return
		}
		shares[share.Number] = OECShare{
			Number:      share.Number,
			Data:        append([]byte(nil), share.Data...),
			OriginalLen: len(data),
		}
		seen[share.Number] = true
	}); err != nil {
		return nil, fmt.Errorf("encode OEC shares: %w", err)
	}
	for i, ok := range seen {
		if !ok {
			return nil, fmt.Errorf("encoder omitted share %d", i)
		}
	}
	return shares, nil
}

type oecShareGroup struct {
	originalLen int
	dataLen     int
	shares      []OECShare
}

// ValidShare checks the fragment bounds and padding before a receiver retains it.
func (c *OECCodec) ValidShare(share OECShare) bool {
	if share.Number < 0 || share.Number >= c.n || share.OriginalLen < 0 || share.OriginalLen > maxOECVertexBytes || len(share.Data) == 0 || len(share.Data) > maxOECShareBytes(c.k) {
		return false
	}
	paddedLen := len(share.Data) * c.k
	if share.OriginalLen > paddedLen {
		return false
	}
	if share.OriginalLen == 0 {
		return paddedLen == c.k
	}
	return ((share.OriginalLen+c.k-1)/c.k)*c.k == paddedLen
}

func (c *OECCodec) groupedShares(received map[int]OECShare) []oecShareGroup {
	groups := make(map[[2]int][]OECShare)
	for sender, share := range received {
		if sender != share.Number || !c.ValidShare(share) {
			continue
		}
		key := [2]int{share.OriginalLen, len(share.Data)}
		groups[key] = append(groups[key], cloneOECShare(share))
	}
	result := make([]oecShareGroup, 0, len(groups))
	for key, shares := range groups {
		sort.Slice(shares, func(i, j int) bool { return shares[i].Number < shares[j].Number })
		result = append(result, oecShareGroup{originalLen: key[0], dataLen: key[1], shares: shares})
	}
	sort.Slice(result, func(i, j int) bool {
		if len(result[i].shares) != len(result[j].shares) {
			return len(result[i].shares) > len(result[j].shares)
		}
		if result[i].originalLen != result[j].originalLen {
			return result[i].originalLen < result[j].originalLen
		}
		return result[i].dataLen < result[j].dataLen
	})
	return result
}

// TryDecode starts trial r at 2f+r+1 shares and requires 2f+1 matches after re-encoding.
func (c *OECCodec) TryDecode(received map[int]OECShare) ([]byte, bool, error) {
	if c == nil || c.fec == nil {
		return nil, false, fmt.Errorf("nil OEC codec")
	}
	matchThreshold := 2*c.f + 1
	groups := c.groupedShares(received)
	for _, group := range groups {
		maxTrial := len(group.shares) - matchThreshold
		if maxTrial < 0 {
			continue
		}
		if maxTrial > c.f {
			maxTrial = c.f
		}
		for r := 0; r <= maxTrial; r++ {
			decodeCount := c.k + 2*r
			if decodeCount > len(group.shares) {
				continue
			}
			fecShares := make([]infectious.Share, decodeCount)
			for i := 0; i < decodeCount; i++ {
				fecShares[i] = infectious.Share{
					Number: group.shares[i].Number,
					Data:   append([]byte(nil), group.shares[i].Data...),
				}
			}
			candidate, err := c.fec.Decode(nil, fecShares)
			if err != nil {
				continue
			}
			if len(candidate) != group.dataLen*c.k || group.originalLen > len(candidate) {
				continue
			}
			encoded, err := c.Encode(candidate[:group.originalLen])
			if err != nil {
				return nil, false, err
			}
			matches := 0
			for _, share := range group.shares {
				if share.Number >= 0 && share.Number < len(encoded) && bytes.Equal(share.Data, encoded[share.Number].Data) {
					matches++
				}
			}
			if matches >= matchThreshold {
				return append([]byte(nil), candidate[:group.originalLen]...), true, nil
			}
		}
	}
	return nil, false, nil
}
