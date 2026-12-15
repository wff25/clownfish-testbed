package aws

import (
	"context"
	"fmt"
	"log"
	"strings"

	"clownfish/src/utils/serialize"
)

type VPC struct {
	VpcId     string `json:"VpcId"`
	CidrBlock string `json:"CidrBlock"`
	Tags      []struct {
		Key   string `json:"Key"`
		Value string `json:"Value"`
	} `json:"Tags"`
}

func DescribeVPCByTag(
	ctx context.Context,
	region, tagKey, tagValue string,
) ([]VPC, error) {

	args := []string{
		"ec2", "describe-vpcs",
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
		Vpcs []VPC `json:"Vpcs"`
	}](res.Stdout)
	if err != nil {
		return nil, err
	}

	return parsed.Vpcs, nil
}

func CreateVPC(
	ctx context.Context,
	region string,
	cidr string,
	tags map[string]string,
) (string, error) {
	log.Println("Creating VPC in region", region, "with CIDR", cidr)

	var tagSpec strings.Builder
	tagSpec.WriteString("ResourceType=vpc,Tags=[")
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
		"ec2", "create-vpc",
		"--region", region,
		"--cidr-block", cidr,
		"--tag-specifications", tagSpec.String(),
		"--output", "json",
	}

	res, err := RunAWS(ctx, DefaultRetry, args...)
	if err != nil {
		return "", err
	}

	parsed, err := serialize.ParseJson[struct {
		Vpc struct {
			VpcId string `json:"VpcId"`
		} `json:"Vpc"`
	}](res.Stdout)
	if err != nil {
		return "", err
	}

	return parsed.Vpc.VpcId, nil
}

func EnsureVPC(
	ctx context.Context,
	region string,
	cidr string,
	tagKey string,
	tagValue string,
) (string, error) {

	vpcs, err := DescribeVPCByTag(ctx, region, tagKey, tagValue)
	if err != nil {
		return "", err
	}

	if len(vpcs) > 0 {
		return vpcs[0].VpcId, nil
	}

	return CreateVPC(ctx, region, cidr, map[string]string{
		tagKey: tagValue,
	})
}
