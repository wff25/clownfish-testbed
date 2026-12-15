package tbls

import (
	"bytes"
	"crypto/cipher"
	"encoding/gob"
	"errors"

	"go.dedis.ch/kyber/v4"
	"go.dedis.ch/kyber/v4/pairing"
	"go.dedis.ch/kyber/v4/share"
	bls "go.dedis.ch/kyber/v4/sign/bdn"
	"go.dedis.ch/kyber/v4/sign/tbls"

	thressign "clownfish/src/utils/thresSign"
)

type TBLS struct {
	recoveryAuth recoveryAuthCache
	suite        pairing.Suite
	random       cipher.Stream
}

func NewTBLS(suite pairing.Suite, random cipher.Stream) *TBLS {
	if suite == nil {
		suite = pairing.NewSuiteBn256()
	}
	if random == nil {
		random = suite.RandomStream()
	}
	return &TBLS{
		suite:  suite,
		random: random,
	}
}

func (t *TBLS) Name() string {
	return "TBLS"
}

func (t *TBLS) DecodePubKey(dat []byte) (*PublicKey, error) {
	g2 := t.suite.G2()
	pk := PublicKey{}
	var data []byte
	buf := bytes.NewBuffer(dat)
	dec := gob.NewDecoder(buf)

	if err := dec.Decode(&pk.N); err != nil {
		return nil, err
	}

	pk.Key = g2.Point()
	if err := dec.Decode(&data); err != nil {
		return nil, err
	}
	if err := pk.Key.UnmarshalBinary(data); err != nil {
		return nil, err
	}

	base := g2.Point()
	if err := dec.Decode(&data); err != nil {
		return nil, err
	}
	if err := base.UnmarshalBinary(data); err != nil {
		return nil, err
	}
	var n int
	if err := dec.Decode(&n); err != nil {
		return nil, err
	}
	commits := make([]kyber.Point, n)
	for i := range commits {
		if err := dec.Decode(&data); err != nil {
			return nil, err
		}
		c := g2.Point()
		if err := c.UnmarshalBinary(data); err != nil {
			return nil, err
		}
		commits[i] = c
	}
	pk.Poly = share.NewPubPoly(g2, base, commits)

	return &pk, nil
}

func (t *TBLS) DecodeKeyShare(dat []byte) (*KeyShare, error) {
	ks := KeyShare{
		I: 0,
		V: t.suite.G2().Scalar(),
	}
	buf := bytes.NewBuffer(dat)
	dec := gob.NewDecoder(buf)
	if err := dec.Decode(&ks.I); err != nil {
		return nil, err
	}
	var data []byte
	if err := dec.Decode(&data); err != nil {
		return nil, err
	}
	if err := ks.V.UnmarshalBinary(data); err != nil {
		return nil, err
	}
	return &ks, nil
}

func (t *TBLS) NewKeys(total uint, threshold uint) (thressign.PublicKey, []thressign.KeyShare, error) {
	priKey, pubKey := bls.NewKeyPair(t.suite, t.random)
	priPoly := share.NewPriPoly(t.suite.G2(), int(threshold), priKey, t.random)
	pubPoly := priPoly.Commit(t.suite.G2().Point().Base())
	keyShares := make([]thressign.KeyShare, total)
	for i := range keyShares {
		keyShares[i] = (*KeyShare)(priPoly.Eval(i + 1))
	}
	return &PublicKey{
		N:    int(total),
		Key:  pubKey,
		Poly: pubPoly,
	}, keyShares, nil
}

func (t *TBLS) Sign(msg []byte, keyShare thressign.KeyShare, pubKey thressign.PublicKey) (thressign.SignShare, error) {
	ks, ok := keyShare.(*KeyShare)
	if !ok {
		return nil, errors.New("invalid key share")
	}
	return tbls.Sign(t.suite, (*share.PriShare)(ks), msg)
}

func (t *TBLS) VerifyShare(msg []byte, sigShare thressign.SignShare, pubKey thressign.PublicKey) error {
	pk, ok := pubKey.(*PublicKey)
	if !ok {
		return errors.New("invalid public key")
	}
	return tbls.Verify(t.suite, pk.Poly, msg, sigShare)
}

func (t *TBLS) Combine(msg []byte, sigShares []thressign.SignShare, pubKey thressign.PublicKey) (thressign.Signature, error) {
	shares := make([][]byte, len(sigShares))
	for i, share := range sigShares {
		shares[i] = share
	}
	pk, ok := pubKey.(*PublicKey)
	if !ok {
		return nil, errors.New("invalid public key")
	}
	return tbls.Recover(t.suite, pk.Poly, msg, shares, pk.Poly.Threshold(), pk.N)
}

func (t *TBLS) Verify(msg []byte, sig thressign.Signature, pubKey thressign.PublicKey) error {
	pk, ok := pubKey.(*PublicKey)
	if !ok {
		return errors.New("invalid public key")
	}
	return bls.Verify(t.suite, pk.Key, msg, sig)
}
