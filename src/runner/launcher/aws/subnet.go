package aws

import (
	"context"
	"fmt"
	"log"
	"strings"

	"clownfish/src/utils/serialize"
)

type Subnet struct {
	SubnetId  string `json:"SubnetId"`
	VpcId     string `json:"VpcId"`
	CidrBlock string `json:"CidrBlock"`
	Tags      []struct {
		Key   string `json:"Key"`
		Value string `json:"Value"`
	} `json:"Tags"`
	AvailabilityZone string `json:"AvailabilityZone"`
}

func DescribeSubnetByTag(
	ctx context.Context,
	region, vpcID, tagKey, tagValue string,
) ([]Subnet, error) {

	args := []string{
		"ec2", "describe-subnets",
		"--region", region,
		"--filters",
		"Name=vpc-id,Values=" + vpcID,
		"Name=tag:" + tagKey + ",Values=" + tagValue,
		"--output", "json",
	}

	res, err := RunAWS(ctx, DefaultRetry, args...)
	if err != nil {
		return nil, err
	}

	parsed, err := serialize.ParseJson[struct {
		Subnets []Subnet `json:"Subnets"`
	}](res.Stdout)
	if err != nil {
		return nil, err
	}

	return parsed.Subnets, nil
}

func EnableSubnetPublicIP(
	ctx context.Context,
	region, subnetID string,
) error {

	args := []string{
		"ec2", "modify-subnet-attribute",
		"--region", region,
		"--subnet-id", subnetID,
		"--map-public-ip-on-launch",
	}

	_, err := RunAWS(ctx, DefaultRetry, args...)
	return err
}

func CreateSubnet(
	ctx context.Context,
	region, vpcID, cidr, availabilityZone string,
	tags map[string]string,
) (string, error) {
	log.Println("Creating subnet in region", region, "with CIDR", cidr, "in availability zone", availabilityZone)

	var tagSpec strings.Builder
	tagSpec.WriteString("ResourceType=subnet,Tags=[")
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
		"ec2", "create-subnet",
		"--region", region,
		"--vpc-id", vpcID,
		"--cidr-block", cidr,
		"--availability-zone", availabilityZone,
		"--tag-specifications", tagSpec.String(),
		"--output", "json",
	}

	res, err := RunAWS(ctx, DefaultRetry, args...)
	if err != nil {
		return "", err
	}

	parsed, err := serialize.ParseJson[struct {
		Subnet struct {
			SubnetId string `json:"SubnetId"`
		} `json:"Subnet"`
	}](res.Stdout)
	if err != nil {
		return "", err
	}

	err = EnableSubnetPublicIP(ctx, region, parsed.Subnet.SubnetId)
	if err != nil {
		return "", err
	}

	return parsed.Subnet.SubnetId, nil
}

func EnsureSubnet(
	ctx context.Context,
	region, vpcID, cidr, availabilityZone string,
	tagKey, tagValue string,
) (string, error) {

	subnets, err := DescribeSubnetByTag(ctx, region, vpcID, tagKey, tagValue)
	if err != nil {
		return "", err
	}

	for _, subnet := range subnets {
		if subnet.CidrBlock == cidr && subnet.AvailabilityZone == availabilityZone {
			return subnet.SubnetId, nil
		}
	}

	return CreateSubnet(ctx, region, vpcID, cidr, availabilityZone, map[string]string{
		tagKey: tagValue,
	})
}

func OfferingZones(ctx context.Context, region, instanceType string) ([]string, error) {
	args := []string{
		"ec2", "describe-instance-type-offerings",
		"--region", region,
		"--location-type", "availability-zone",
		"--filters", "Name=instance-type,Values=" + instanceType,
		"--query", "InstanceTypeOfferings[].Location",
		"--output", "json",
	}
	res, err := RunAWS(ctx, DefaultRetry, args...)
	if err != nil {
		return nil, err
	}
	parsed, err := serialize.ParseJson[[]string](res.Stdout)
	if err != nil {
		return nil, err
	}
	return *parsed, nil
}

func DescribeAvailabilityZones(ctx context.Context, region string) ([]string, error) {
	args := []string{
		"ec2", "describe-availability-zones",
		"--region", region,
		"--query", "AvailabilityZones[?State=='available'].ZoneName",
		"--output", "json",
	}
	res, err := RunAWS(ctx, DefaultRetry, args...)
	if err != nil {
		return nil, err
	}
	parsed, err := serialize.ParseJson[[]string](res.Stdout)
	if err != nil {
		return nil, err
	}
	return *parsed, nil
}
