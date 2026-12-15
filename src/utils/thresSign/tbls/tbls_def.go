package tbls

import (
	"bytes"
	"encoding/gob"

	"go.dedis.ch/kyber/v4"
	"go.dedis.ch/kyber/v4/share"
)

type PublicKey struct {
	N    int
	Key  kyber.Point
	Poly *share.PubPoly
}

func (pk *PublicKey) MarshalBinary() ([]byte, error) {
	var buf bytes.Buffer
	enc := gob.NewEncoder(&buf)
	enc.Encode(pk.N)
	data, err := pk.Key.MarshalBinary()
	if err != nil {
		return nil, err
	}
	enc.Encode(data)
	base, commits := pk.Poly.Info()
	data, err = base.MarshalBinary()
	if err != nil {
		return nil, err
	}
	enc.Encode(data)
	enc.Encode(len(commits))
	for _, c := range commits {
		data, err = c.MarshalBinary()
		if err != nil {
			return nil, err
		}
		enc.Encode(data)
	}
	return buf.Bytes(), nil
}

type Signature []byte

type KeyShare share.PriShare

func (ks *KeyShare) MarshalBinary() ([]byte, error) {
	buf := bytes.Buffer{}
	enc := gob.NewEncoder(&buf)
	enc.Encode(ks.I)
	data, err := ks.V.MarshalBinary()
	if err != nil {
		return nil, err
	}
	enc.Encode(data)
	return buf.Bytes(), nil
}

type SignShare []byte
