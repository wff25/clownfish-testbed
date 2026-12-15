package aggregatebls

import (
	"bytes"
	"errors"
	"math/big"

	"go.dedis.ch/kyber/v4"
	"go.dedis.ch/kyber/v4/pairing"
	"go.dedis.ch/kyber/v4/pairing/bn256"

	thressign "clownfish/src/utils/thresSign"
)

// SupportCrypto binds support votes to the registered roster.
type SupportCrypto struct {
	method *AggregateBLS
	key    *PublicKey
}

func NewSupportCrypto(method *AggregateBLS, key *PublicKey) (*SupportCrypto, error) {
	if method == nil {
		return nil, errors.New("missing support method")
	}
	if err := validatePublicKey(key); err != nil {
		return nil, err
	}
	switch s := method.suite.(type) {
	case *bn256.Suite:
	case *pairing.SuiteBn256:
		if _, ok := s.Suite.(*bn256.Suite); !ok {
			return nil, errors.New("support requires audited bn256")
		}
	default:
		return nil, errors.New("support requires audited bn256")
	}
	for _, p := range key.Keys {
		if p == nil {
			return nil, errors.New("nil support roster key")
		}
	}
	raw, err := key.MarshalBinary()
	if err != nil {
		return nil, err
	}
	frozen, err := method.DecodePubKey(raw)
	if err != nil {
		return nil, err
	}
	// Check G2 subgroup membership with (order-1)P + P.
	orderMinusOne := new(big.Int).Sub(new(big.Int).Set(bn256.Order), big.NewInt(1))
	scalar := method.suite.G2().Scalar().SetBytes(orderMinusOne.Bytes())
	for _, p := range frozen.Keys {
		if p == nil || p.Equal(method.suite.G2().Point().Null()) {
			return nil, errors.New("identity support roster key")
		}
		product := method.suite.G2().Point().Mul(scalar, p)
		if !method.suite.G2().Point().Add(product, p).Equal(method.suite.G2().Point().Null()) {
			return nil, errors.New("support roster key outside prime-order subgroup")
		}
	}

	// SUPPORT uses the keys registered at startup.
	return &SupportCrypto{method: method, key: frozen}, nil
}

func (c *SupportCrypto) decode(from int, raw thressign.SignShare) (kyber.Point, error) {
	s, err := decodeSignShare(raw)
	if err != nil {
		return nil, err
	}
	if from < 0 || from >= c.key.N || s.SignerID != from {
		return nil, errors.New("support signer mismatch")
	}
	p := c.method.suite.G1().Point()
	if len(s.Signature) != 64 {
		return nil, errors.New("support signature length")
	}
	if err = p.UnmarshalBinary(s.Signature); err != nil {
		return nil, err
	}
	canonical, err := p.MarshalBinary()
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(canonical, s.Signature) || p.Equal(c.method.suite.G1().Point().Null()) {
		return nil, errors.New("noncanonical or identity support signature")
	}
	return p, nil
}

func (c *SupportCrypto) Candidate(from int, raw thressign.SignShare) error {
	_, err := c.decode(from, raw)
	return err
}
