package tbls

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"

	"go.dedis.ch/kyber/v4"
	"go.dedis.ch/kyber/v4/pairing"
	"go.dedis.ch/kyber/v4/pairing/bn256"
	"go.dedis.ch/kyber/v4/share"

	thressign "clownfish/src/utils/thresSign"
)

type candidateCBCShare struct {
	owner   *CBCCrypto
	message [32]byte
	index   int
	point   kyber.Point // immutable after decoding
}

// The on-curve check suffices for bn256 G1 because its order is prime.
func optimisticSuiteSupported(s pairing.Suite) bool {
	switch v := s.(type) {
	case *bn256.Suite:
		return true
	case *pairing.SuiteBn256:
		_, ok := v.Suite.(*bn256.Suite)
		return ok
	default:
		return false
	}
}

// CandidateShare checks encoding and signer identity before aggregation.
func (c *CBCCrypto) CandidateShare(from int, msg, sig []byte) (token any, err error) {
	if err = validateCBCSigner(from, c.key.N, sig); err != nil {
		return nil, err
	}
	frozen := append([]byte(nil), sig...)
	digest := sha256.Sum256(msg)
	p := c.method.suite.G1().Point()
	if len(frozen) != 2+p.MarshalSize() {
		return nil, errors.New("invalid CBC candidate length")
	}
	if err = p.UnmarshalBinary(frozen[2:]); err != nil {
		return nil, err
	}
	canonical, e := p.MarshalBinary()
	if e != nil {
		return nil, e
	}
	if !bytes.Equal(canonical, frozen[2:]) || p.Equal(c.method.suite.G1().Point().Null()) {
		return nil, errors.New("noncanonical or identity CBC candidate")
	}
	return &candidateCBCShare{owner: c, message: digest, index: from + 1, point: p}, nil
}

func (c *CBCCrypto) CombineCandidates(msg []byte, candidates []any, n, f int) (thressign.Signature, error) {
	threshold := c.key.Poly.Threshold()
	if n != c.key.N || !thressign.ValidThreshold(n, f, threshold) {
		return nil, errors.New("CBC optimistic committee/threshold mismatch")
	}
	if len(candidates) != threshold {
		return nil, errors.New("CBC requires exactly N-F candidates")
	}
	frozenMsg := append([]byte(nil), msg...)
	digest := sha256.Sum256(frozenMsg)
	points := make([]*share.PubShare, threshold)
	seen := make(map[int]bool, threshold)
	for i, raw := range candidates {
		token, ok := raw.(*candidateCBCShare)
		if !ok || token == nil || token.owner != c || token.message != digest || token.index < 1 || token.index > n || seen[token.index] {
			return nil, errors.New("invalid CBC candidate token")
		}
		points[i] = &share.PubShare{I: token.index, V: token.point}
		seen[token.index] = true
	}
	recovered, e := share.RecoverCommit(c.method.suite.G1(), points, threshold, n)
	if e != nil {
		return nil, fmt.Errorf("optimistic recover: %w", e)
	}
	signature, e := recovered.MarshalBinary()
	if e != nil {
		return nil, e
	}
	e = c.method.Verify(frozenMsg, signature, c.key)
	if e != nil {
		return nil, fmt.Errorf("optimistic final QC: %w", e)
	}
	return signature, nil
}

var _ thressign.CBCCrypto = (*CBCCrypto)(nil)
