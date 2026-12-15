package aws

import (
	"context"
	"errors"
	"fmt"
	"log"

	"clownfish/src/utils/serialize"
)

type SecurityGroup struct {
	GroupId       string `json:"GroupId"`
	GroupName     string `json:"GroupName"`
	VpcId         string `json:"VpcId"`
	IpPermissions []struct {
		IpProtocol string `json:"IpProtocol"`
		FromPort   int    `json:"FromPort"`
		ToPort     int    `json:"ToPort"`
		IpRanges   []struct {
			CidrIp string `json:"CidrIp"`
		} `json:"IpRanges"`
	} `json:"IpPermissions"`
}

func DescribeSecurityGroupByTag(
	ctx context.Context,
	region, vpcID, tagKey, tagValue string,
) ([]SecurityGroup, error) {

	args := []string{
		"ec2", "describe-security-groups",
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
		SecurityGroups []SecurityGroup `json:"SecurityGroups"`
	}](res.Stdout)
	if err != nil {
		return nil, err
	}

	return parsed.SecurityGroups, nil
}

func CreateSecurityGroup(
	ctx context.Context,
	region, vpcID, name, desc string,
	tags map[string]string,
) (string, error) {
	log.Println("Creating security group in region", region, "with name", name)

	tagSpec := "ResourceType=security-group,Tags=["
	first := true
	for k, v := range tags {
		if !first {
			tagSpec += ","
		}
		first = false
		tagSpec += fmt.Sprintf("{Key=%s,Value=%s}", k, v)
	}
	tagSpec += "]"

	args := []string{
		"ec2", "create-security-group",
		"--region", region,
		"--group-name", name,
		"--description", desc,
		"--vpc-id", vpcID,
		"--tag-specifications", tagSpec,
		"--output", "json",
	}

	res, err := RunAWS(ctx, DefaultRetry, args...)
	if err != nil {
		return "", err
	}

	parsed, err := serialize.ParseJson[struct {
		GroupId string `json:"GroupId"`
	}](res.Stdout)
	if err != nil {
		return "", err
	}

	return parsed.GroupId, nil
}

func EnsureSecurityGroup(
	ctx context.Context,
	region, vpcID, name, desc string,
	tagKey, tagValue string,
) (string, error) {

	sgs, err := DescribeSecurityGroupByTag(ctx, region, vpcID, tagKey, tagValue)
	if err != nil {
		return "", err
	}

	if len(sgs) > 0 {
		return sgs[0].GroupId, nil
	}

	return CreateSecurityGroup(
		ctx,
		region,
		vpcID,
		name,
		desc,
		map[string]string{
			tagKey: tagValue,
		},
	)
}

func hasIngressRule(
	sg SecurityGroup,
	proto string,
	from, to int,
	cidr string,
) bool {

	for _, p := range sg.IpPermissions {
		if p.IpProtocol != proto ||
			p.FromPort != from ||
			p.ToPort != to {
			continue
		}

		for _, r := range p.IpRanges {
			if r.CidrIp == cidr {
				return true
			}
		}
	}
	return false
}

func AuthorizeIngress(
	ctx context.Context,
	region, sgID string,
	proto string,
	from, to int,
	cidr string,
) error {

	args := []string{
		"ec2", "authorize-security-group-ingress",
		"--region", region,
		"--group-id", sgID,
		"--protocol", proto,
		"--port", fmt.Sprintf("%d-%d", from, to),
		"--cidr", cidr,
	}

	_, err := RunAWS(ctx, DefaultRetry, args...)
	if err != nil {
		if errors.Is(err, ErrAlreadyExists) {
			return nil
		}
		return err
	}
	return nil
}

type IngressRule struct {
	Protocol string
	FromPort int
	ToPort   int
	Cidr     string
}

func EnsureIngressRules(
	ctx context.Context,
	region string,
	sg SecurityGroup,
	rules []IngressRule,
) error {

	for _, r := range rules {
		if hasIngressRule(sg, r.Protocol, r.FromPort, r.ToPort, r.Cidr) {
			continue
		}
		if err := AuthorizeIngress(
			ctx,
			region,
			sg.GroupId,
			r.Protocol,
			r.FromPort,
			r.ToPort,
			r.Cidr,
		); err != nil {
			return err
		}
	}
	return nil
}
