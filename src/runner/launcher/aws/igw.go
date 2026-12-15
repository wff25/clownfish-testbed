package aws

import (
	"context"
	"errors"
	"fmt"
	"log"

	"clownfish/src/utils/serialize"
)

type InternetGateway struct {
	InternetGatewayId string `json:"InternetGatewayId"`
	Attachments       []struct {
		VpcId string `json:"VpcId"`
		State string `json:"State"`
	} `json:"Attachments"`
	Tags []struct {
		Key   string `json:"Key"`
		Value string `json:"Value"`
	} `json:"Tags"`
}

func DescribeIGWByTag(
	ctx context.Context,
	region, tagKey, tagValue string,
) ([]InternetGateway, error) {

	args := []string{
		"ec2", "describe-internet-gateways",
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
		InternetGateways []InternetGateway `json:"InternetGateways"`
	}](res.Stdout)
	if err != nil {
		return nil, err
	}

	return parsed.InternetGateways, nil
}

func CreateIGW(
	ctx context.Context,
	region string,
	tags map[string]string,
) (string, error) {
	log.Println("Creating internet gateway in region", region)

	tagSpec := "ResourceType=internet-gateway,Tags=["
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
		"ec2", "create-internet-gateway",
		"--region", region,
		"--tag-specifications", tagSpec,
		"--output", "json",
	}

	res, err := RunAWS(ctx, DefaultRetry, args...)
	if err != nil {
		return "", err
	}

	parsed, err := serialize.ParseJson[struct {
		InternetGateway struct {
			InternetGatewayId string `json:"InternetGatewayId"`
		} `json:"InternetGateway"`
	}](res.Stdout)
	if err != nil {
		return "", err
	}

	return parsed.InternetGateway.InternetGatewayId, nil
}

func AttachIGW(
	ctx context.Context,
	region, igwID, vpcID string,
) error {

	args := []string{
		"ec2", "attach-internet-gateway",
		"--region", region,
		"--internet-gateway-id", igwID,
		"--vpc-id", vpcID,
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

func EnsureInternetGateway(
	ctx context.Context,
	region, vpcID, tagKey, tagValue string,
) (string, error) {

	igws, err := DescribeIGWByTag(ctx, region, tagKey, tagValue)
	if err != nil {
		return "", err
	}

	var igwID string

	if len(igws) > 0 {
		igwID = igws[0].InternetGatewayId
	} else {
		igwID, err = CreateIGW(ctx, region, map[string]string{
			tagKey: tagValue,
		})
		if err != nil {
			return "", err
		}
	}

	return igwID, AttachIGW(ctx, region, igwID, vpcID)
}
