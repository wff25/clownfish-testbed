package aws

import (
	"context"
	"fmt"
	"log"
	"os"
	"strings"

	"clownfish/src/utils/serialize"
)

type KeyPair struct {
	KeyName   string `json:"KeyName"`
	KeyPairId string `json:"KeyPairId"`
	Tags      []struct {
		Key   string `json:"Key"`
		Value string `json:"Value"`
	} `json:"Tags"`
}

func DescribeKeyPairsByTag(
	ctx context.Context,
	region string,
	tagKey string,
	tagValue string,
) ([]KeyPair, error) {

	args := []string{
		"ec2", "describe-key-pairs",
		"--region", region,
		"--filters",
		"Name=tag:" + tagKey + ",Values=" + tagValue,
		"--output", "json",
	}

	res, err := RunAWS(ctx, DefaultRetry, args...)
	if err != nil {
		return nil, err
	}

	parsed, err := serialize.ParseJson[struct {
		KeyPairs []KeyPair `json:"KeyPairs"`
	}](res.Stdout)
	if err != nil {
		return nil, err
	}

	return parsed.KeyPairs, nil
}

type CreateKeyPairResult struct {
	KeyName     string `json:"KeyName"`
	KeyPairId   string `json:"KeyPairId"`
	KeyMaterial string `json:"KeyMaterial"` // PEM encoded private key
}

func CreateKeyPair(
	ctx context.Context,
	region string,
	keyName string,
	tags map[string]string,
) (*CreateKeyPairResult, error) {
	log.Println("Creating key pair in region", region, "with name", keyName)

	var tagSpec strings.Builder
	tagSpec.WriteString("ResourceType=key-pair,Tags=[")

	first := true
	for k, v := range tags {
		if !first {
			tagSpec.WriteString(",")
		}
		first = false
		fmt.Fprintf(&tagSpec, "{Key=%s,Value=%s}", k, v)
	}
	tagSpec.WriteString("]")

	args := []string{
		"ec2", "create-key-pair",
		"--region", region,
		"--key-name", keyName,
		"--key-type", "rsa",
		"--tag-specifications", tagSpec.String(),
		"--output", "json",
	}

	res, err := RunAWS(ctx, DefaultRetry, args...)
	if err != nil {
		return nil, err
	}

	return serialize.ParseJson[CreateKeyPairResult](res.Stdout)
}

func EnsureKeyPair(
	ctx context.Context,
	region string,
	keyName string,
	tagKey string,
	tagValue string,
) (*CreateKeyPairResult, error) {

	exist, err := DescribeKeyPairsByTag(ctx, region, tagKey, tagValue)
	if err != nil {
		return nil, err
	}

	for _, kp := range exist {
		if kp.KeyName == keyName {
			return &CreateKeyPairResult{
				KeyName:   kp.KeyName,
				KeyPairId: kp.KeyPairId,
			}, nil
		}
	}

	return CreateKeyPair(
		ctx,
		region,
		keyName,
		map[string]string{
			tagKey: tagValue,
		},
	)
}

func SavePrivateKey(path string, pem string) error {
	if err := os.WriteFile(path, []byte(pem), 0600); err != nil {
		return err
	}
	return nil
}
