package tbls

import (
	"errors"

	ts "clownfish/src/utils/thresSign"
)

type RecoveryCrypto struct {
	method *TBLS
	key    *PublicKey
}

func NewRecoveryCrypto(method *TBLS, key *PublicKey) (*RecoveryCrypto, error) {
	if method == nil || key == nil || key.Key == nil || key.Poly == nil || key.N < 1 || key.Poly.Threshold() < 1 || key.Poly.Threshold() > key.N {
		return nil, errors.New("invalid recovery key")
	}
	data, err := key.MarshalBinary()
	if err != nil {
		return nil, err
	}
	snapshot, err := method.DecodePubKey(data)
	if err != nil {
		return nil, err
	}
	if !snapshot.Key.Equal(snapshot.Poly.Commit()) {
		return nil, errors.New("recovery group key differs from polynomial")
	}
	return &RecoveryCrypto{method: method, key: snapshot}, nil
}

func (r *RecoveryCrypto) ValidateSigner(from int, sig []byte, n, f int) error {
	if n != r.key.N || f < 0 || f > (n-1)/3 || !ts.ValidThreshold(n, f, r.key.Poly.Threshold()) {
		return errors.New("recovery committee/threshold mismatch")
	}
	return r.method.ValidateCBCSigner(r.key, from, n, sig)
}

func (r *RecoveryCrypto) VerifyShare(msg, sig []byte) error {
	return r.method.VerifyShare(msg, sig, r.key)
}

type SailfishRecoveryCrypto struct {
	ts.RecoveryCrypto
	tc, nvc *RecoveryCrypto
}

func NewSailfishRecoveryCrypto(method *TBLS, key *PublicKey) (*SailfishRecoveryCrypto, error) {
	tc, err := NewRecoveryCrypto(method, key)
	if err != nil {
		return nil, err
	}
	nvc, err := NewRecoveryCrypto(method, key)
	if err != nil {
		return nil, err
	}
	return &SailfishRecoveryCrypto{RecoveryCrypto: tc, tc: tc, nvc: nvc}, nil
}

func (r *SailfishRecoveryCrypto) ForDomain(domain string) (ts.RecoveryCrypto, error) {
	switch domain {
	case "timeout":
		return r.tc, nil
	case "novote":
		return r.nvc, nil
	default:
		return nil, errors.New("unknown recovery certificate domain")
	}
}
