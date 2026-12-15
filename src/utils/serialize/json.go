package serialize

import (
	"encoding/json"
	"log"
	"os"
	"path/filepath"
)

func JsonSerialize(data any) []byte {
	if data == nil {
		return nil
	}
	result, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		log.Panic(err)
	}
	return result
}

func JsonSerializeOneLine(data any) []byte {
	if data == nil {
		return nil
	}
	result, err := json.Marshal(data)
	if err != nil {
		log.Panic(err)
	}
	return result
}

func ParseJson[T any](data []byte) (*T, error) {
	var v T
	err := json.Unmarshal(data, &v)
	if err != nil {
		return nil, err
	}
	return &v, nil
}

func ReadJsonFromFile(filePath string, v any) error {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, v)
}

func WriteJsonToFile(filePath string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(filePath)
	tmp, err := os.CreateTemp(dir, ".tmp-json-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpPath, filePath)
}
