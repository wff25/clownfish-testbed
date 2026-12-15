package aws

import (
	"context"
	"fmt"
)

func EnsureNetwork(
	ctx context.Context,
	region,
	vpcCidr, subnetCidr string, subnetInterval int,
	tagKey, tagValue string,
) (string, []string, string, string, error) {
	vpcID, err := EnsureVPC(ctx, region, vpcCidr, tagKey, tagValue)
	if err != nil {
		return "", nil, "", "", err
	}
	igwID, err := EnsureInternetGateway(ctx, region, vpcID, tagKey, tagValue)
	if err != nil {
		return "", nil, "", "", err
	}
	routeTableID, err := EnsureRouteTable(ctx, region, vpcID, igwID, tagKey, tagValue)
	if err != nil {
		return "", nil, "", "", err
	}
	availabilityZones, err := DescribeAvailabilityZones(ctx, region)
	if err != nil {
		return "", nil, "", "", err
	}
	subnetIDs := make([]string, len(availabilityZones))
	for i, az := range availabilityZones {
		subnetCIDR := fmt.Sprintf(subnetCidr, subnetInterval*(i+1))
		subnetID, err := EnsureSubnet(ctx, region, vpcID, subnetCIDR, az, tagKey, tagValue)
		if err != nil {
			return "", nil, "", "", err
		}
		err = AssociateRouteTable(ctx, region, routeTableID, subnetID)
		if err != nil {
			return "", nil, "", "", err
		}
		subnetIDs[i] = subnetID
	}
	return vpcID, subnetIDs, igwID, routeTableID, nil
}
