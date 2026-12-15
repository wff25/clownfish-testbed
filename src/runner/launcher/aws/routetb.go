package aws

import (
	"context"
	"errors"
	"fmt"
	"log"

	"clownfish/src/utils/serialize"
)

type RouteTable struct {
	RouteTableId string `json:"RouteTableId"`
	VpcId        string `json:"VpcId"`
	Routes       []struct {
		DestinationCidrBlock string `json:"DestinationCidrBlock"`
		GatewayId            string `json:"GatewayId"`
	} `json:"Routes"`
}

func DescribeRouteTableByTag(
	ctx context.Context,
	region, vpcID, tagKey, tagValue string,
) ([]RouteTable, error) {

	args := []string{
		"ec2", "describe-route-tables",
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
		RouteTables []RouteTable `json:"RouteTables"`
	}](res.Stdout)
	if err != nil {
		return nil, err
	}

	return parsed.RouteTables, nil
}

func CreateRouteTable(
	ctx context.Context,
	region, vpcID string,
	tags map[string]string,
) (string, error) {
	log.Println("Creating route table in region", region)

	tagSpec := "ResourceType=route-table,Tags=["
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
		"ec2", "create-route-table",
		"--region", region,
		"--vpc-id", vpcID,
		"--tag-specifications", tagSpec,
		"--output", "json",
	}

	res, err := RunAWS(ctx, DefaultRetry, args...)
	if err != nil {
		return "", err
	}

	parsed, err := serialize.ParseJson[struct {
		RouteTable struct {
			RouteTableId string `json:"RouteTableId"`
		} `json:"RouteTable"`
	}](res.Stdout)
	if err != nil {
		return "", err
	}

	return parsed.RouteTable.RouteTableId, nil
}

func EnsureDefaultRoute(
	ctx context.Context,
	region, routeTableID, igwID string,
) error {

	args := []string{
		"ec2", "create-route",
		"--region", region,
		"--route-table-id", routeTableID,
		"--destination-cidr-block", "0.0.0.0/0",
		"--gateway-id", igwID,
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

func EnsureRouteTable(
	ctx context.Context,
	region, vpcID, igwID, tagKey, tagValue string,
) (string, error) {

	tables, err := DescribeRouteTableByTag(ctx, region, vpcID, tagKey, tagValue)
	if err != nil {
		return "", err
	}

	var rtID string

	if len(tables) > 0 {
		rtID = tables[0].RouteTableId
	} else {
		rtID, err = CreateRouteTable(ctx, region, vpcID, map[string]string{
			tagKey: tagValue,
		})
		if err != nil {
			return "", err
		}
	}

	return rtID, EnsureDefaultRoute(ctx, region, rtID, igwID)
}

func AssociateRouteTable(
	ctx context.Context,
	region, routeTableID, subnetID string,
) error {

	args := []string{
		"ec2", "associate-route-table",
		"--region", region,
		"--route-table-id", routeTableID,
		"--subnet-id", subnetID,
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
