package tbls

import (
	"crypto/sha256"
	"errors"
	"fmt"

	"go.dedis.ch/kyber/v4"
	"go.dedis.ch/kyber/v4/share"
	"go.dedis.ch/kyber/v4/sign/bls"
	kt "go.dedis.ch/kyber/v4/sign/tbls"

	thressign "clownfish/src/utils/thresSign"
)

type verifiedCBCShare struct {
	owner   *CBCCrypto
	message [32]byte
	index   int
	sig     []byte
}

// CBCCrypto pins the polynomial and its public shares for one session.
type CBCCrypto struct {
	method  *TBLS
	key     *PublicKey
	points  map[int]kyber.Point
	session string
}

func (c *CBCCrypto) Committee() thressign.CBCCommittee {
	return thressign.CBCCommittee{N: c.key.N, Threshold: c.key.Poly.Threshold(), Session: c.session}
}

func NewCBCCrypto(method *TBLS, key *PublicKey, session string) (*CBCCrypto, error) {
	if session == "" {
		return nil, errors.New("missing CBC session")
	}
	if method == nil || key == nil || key.Key == nil || key.Poly == nil || key.N < 1 || key.Poly.Threshold() < 1 || key.Poly.Threshold() > key.N {
		return nil, errors.New("invalid CBC key")
	}
	if !optimisticSuiteSupported(method.suite) {
		return nil, errors.New("optimistic CBC requires audited bn256 suite")
	}
	data, err := key.MarshalBinary()
	if err != nil {
		return nil, err
	}
	snapshot, err := method.DecodePubKey(data)
	if err != nil {
		return nil, err
	}
	if snapshot.Key.Equal(method.suite.G2().Point().Null()) {
		return nil, errors.New("optimistic CBC unsupported identity group key")
	}
	if !snapshot.Key.Equal(snapshot.Poly.Commit()) {
		return nil, errors.New("CBC group key differs from polynomial")
	}
	c := &CBCCrypto{method: method, key: snapshot, session: session}
	c.points = make(map[int]kyber.Point, snapshot.N)
	for index := 1; index <= snapshot.N; index++ {
		c.points[index] = snapshot.Poly.Eval(index).V
		// A zero public share would produce a rejected identity signature.
		if c.points[index].Equal(method.suite.G2().Point().Null()) {
			return nil, fmt.Errorf("optimistic CBC unsupported identity public-share key at index %d", index)
		}
	}
	return c, nil
}

// ValidateCBCSigner implements the exact mapping used by NewKeys (Eval(i+1)).
func (t *TBLS) ValidateCBCSigner(pub thressign.PublicKey, from, n int, sig []byte) error {
	key, ok := pub.(*PublicKey)
	if !ok || key.N != n {
		return errors.New("CBC committee/key mismatch")
	}
	return validateCBCSigner(from, key.N, sig)
}

func validateCBCSigner(from, n int, sig []byte) error {
	idx, err := kt.SigShare(sig).Index()
	if err != nil || from < 0 || from >= n || idx < 1 || idx > n || idx != from+1 {
		return errors.New("CBC signer/index mismatch")
	}
	return nil
}

func (c *CBCCrypto) VerifyShare(from int, msg, sig []byte) (token any, err error) {
	if err = validateCBCSigner(from, c.key.N, sig); err != nil {
		return nil, err
	}
	// Bind the token to a private copy of the verified bytes.
	frozenMsg := append([]byte(nil), msg...)
	frozenSig := append([]byte(nil), sig...)
	err = bls.Verify(c.method.suite, c.points[from+1], frozenMsg, frozenSig[2:])
	if err != nil {
		return nil, err
	}
	return &verifiedCBCShare{owner: c, message: sha256.Sum256(frozenMsg), index: from + 1, sig: frozenSig}, nil
}

func (c *CBCCrypto) CombineVerified(msg []byte, tokens []any) (sig thressign.Signature, err error) {
	digest := sha256.Sum256(msg)
	if len(tokens) < c.key.Poly.Threshold() {
		return nil, errors.New("insufficient verified shares")
	}
	seen := make(map[int]bool, len(tokens))
	accepted := make([]*verifiedCBCShare, len(tokens))
	for i, raw := range tokens {
		token, ok := raw.(*verifiedCBCShare)
		if !ok || token == nil || token.owner != c || token.message != digest || token.index < 1 || token.index > c.key.N || seen[token.index] {
			return nil, errors.New("invalid CBC verified token")
		}
		seen[token.index] = true
		accepted[i] = token
	}
	points := make([]*share.PubShare, c.key.Poly.Threshold())
	for i := range points {
		token := accepted[i]
		point := c.method.suite.G1().Point()
		err = point.UnmarshalBinary(token.sig[2:])
		if err != nil {
			return nil, err
		}
		points[i] = &share.PubShare{I: token.index, V: point}
	}
	var recovered kyber.Point
	recovered, err = share.RecoverCommit(c.method.suite.G1(), points, c.key.Poly.Threshold(), c.key.N)
	if err != nil {
		return nil, err
	}
	sig, err = recovered.MarshalBinary()
	if err != nil {
		return nil, err
	}
	err = c.method.Verify(msg, sig, c.key)
	if err != nil {
		return nil, err
	}
	return sig, nil
}
