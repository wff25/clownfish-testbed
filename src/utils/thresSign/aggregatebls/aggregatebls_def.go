package aggregatebls

import (
	"bytes"
	"encoding/gob"

	"go.dedis.ch/kyber/v4"
)

type PublicKey struct {
	N         int
	Threshold int
	Keys      []kyber.Point
}

func (pk *PublicKey) MarshalBinary() ([]byte, error) {
	var buf bytes.Buffer
	enc := gob.NewEncoder(&buf)
	if err := enc.Encode(pk.N); err != nil {
		return nil, err
	}
	if err := enc.Encode(pk.Threshold); err != nil {
		return nil, err
	}
	if err := enc.Encode(len(pk.Keys)); err != nil {
		return nil, err
	}
	for _, key := range pk.Keys {
		data, err := key.MarshalBinary()
		if err != nil {
			return nil, err
		}
		if err := enc.Encode(data); err != nil {
			return nil, err
		}
	}
	return buf.Bytes(), nil
}

type KeyShare struct {
	ID  int
	Key kyber.Scalar
}

func (ks *KeyShare) MarshalBinary() ([]byte, error) {
	var buf bytes.Buffer
	enc := gob.NewEncoder(&buf)
	if err := enc.Encode(ks.ID); err != nil {
		return nil, err
	}
	data, err := ks.Key.MarshalBinary()
	if err != nil {
		return nil, err
	}
	if err := enc.Encode(data); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

type signShareWire struct {
	SignerID  int
	Signature []byte
}

type qcWire struct {
	Signature []byte
	BitList   []byte
}
