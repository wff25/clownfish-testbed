package serialize

import (
	"bytes"
	"encoding/gob"
	"log"
)

// Serialize panics on encoding failure.
func Serialize(data any) []byte {
	if data == nil {
		return nil
	}
	var buf bytes.Buffer
	enc := gob.NewEncoder(&buf)
	err := enc.Encode(data)
	if err != nil {
		log.Panic(err)
	}
	return buf.Bytes()
}

func SerializeWithError(data any) ([]byte, error) {
	if data == nil {
		return nil, nil
	}
	var buf bytes.Buffer
	enc := gob.NewEncoder(&buf)
	err := enc.Encode(data)
	if err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func Deserialize(data []byte, v any) error {
	buf := bytes.NewBuffer(data)
	dec := gob.NewDecoder(buf)
	return dec.Decode(v)
}

func Parse[T any](data []byte) (*T, error) {
	var v T
	err := Deserialize(data, &v)
	if err != nil {
		return nil, err
	}
	return &v, nil
}
