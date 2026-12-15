package aws

import (
	"context"
	"fmt"

	"clownfish/src/utils/serialize"
)

type InstanceInfo struct {
	InstanceId string
	Type       string
	PrivateIp  string
	PublicIp   string

	State string
}

func GetIDsFromInstances(instances []InstanceInfo) []string {
	ids := make([]string, len(instances))
	for i, inst := range instances {
		ids[i] = inst.InstanceId
	}
	return ids
}

func DescribeInstancesByIDs(
	ctx context.Context,
	region string,
	ids []string,
) ([]InstanceInfo, error) {

	args := []string{
		"ec2", "describe-instances",
		"--region", region,
		"--instance-ids",
	}
	args = append(args, ids...)
	args = append(args, "--output", "json")
	res, err := RunAWS(ctx, DefaultRetry, args...)
	if err != nil {
		return nil, err
	}
	parsed, err := serialize.ParseJson[struct {
		Reservations []struct {
			Instances []struct {
				InstanceId       string `json:"InstanceId"`
				InstanceType     string `json:"InstanceType"`
				PrivateIpAddress string `json:"PrivateIpAddress"`
				PublicIpAddress  string `json:"PublicIpAddress"`
				State            struct {
					Name string `json:"Name"`
				} `json:"State"`
			} `json:"Instances"`
		} `json:"Reservations"`
	}](res.Stdout)
	if err != nil {
		return nil, err
	}

	var infos []InstanceInfo
	for _, reservation := range parsed.Reservations {
		for _, instance := range reservation.Instances {
			if instance.State.Name == "shutting-down" || instance.State.Name == "terminated" {
				continue
			}
			infos = append(infos, InstanceInfo{
				InstanceId: instance.InstanceId,
				Type:       instance.InstanceType,
				PrivateIp:  instance.PrivateIpAddress,
				PublicIp:   instance.PublicIpAddress,
				State:      instance.State.Name,
			})
		}
	}
	return infos, nil
}

func DescribeInstancesByTags(
	ctx context.Context,
	region string,
	tags map[string]string,
) ([]InstanceInfo, error) {

	var filters []string
	for k, v := range tags {
		filters = append(filters, fmt.Sprintf("Name=tag:%s,Values=%s", k, v))
	}
	args := []string{
		"ec2", "describe-instances",
		"--region", region,
		"--filters",
	}
	args = append(args, filters...)
	args = append(args, "--output", "json")
	res, err := RunAWS(ctx, DefaultRetry, args...)
	if err != nil {
		return nil, err
	}

	parsed, err := serialize.ParseJson[struct {
		Reservations []struct {
			Instances []struct {
				InstanceId       string `json:"InstanceId"`
				InstanceType     string `json:"InstanceType"`
				PrivateIpAddress string `json:"PrivateIpAddress"`
				PublicIpAddress  string `json:"PublicIpAddress"`
				State            struct {
					Name string `json:"Name"`
				} `json:"State"`
			} `json:"Instances"`
		} `json:"Reservations"`
	}](res.Stdout)
	if err != nil {
		return nil, err
	}
	var infos []InstanceInfo
	for _, reservation := range parsed.Reservations {
		for _, instance := range reservation.Instances {
			if instance.State.Name == "shutting-down" || instance.State.Name == "terminated" {
				continue
			}
			infos = append(infos, InstanceInfo{
				InstanceId: instance.InstanceId,
				Type:       instance.InstanceType,
				PrivateIp:  instance.PrivateIpAddress,
				PublicIp:   instance.PublicIpAddress,
				State:      instance.State.Name,
			})
		}
	}
	return infos, nil
}

func RunInstances(
	ctx context.Context,
	region, ami, instanceType,
	keyName, subnetID, sgID,
	userData string,
	tags map[string]string,
	count int,
) ([]string, error) {

	tagSpec := fmt.Sprintf(
		"ResourceType=instance,Tags=[%s]",
		formatTags(tags),
	)

	args := []string{
		"ec2", "run-instances",
		"--region", region,
		"--image-id", ami,
		"--count", fmt.Sprintf("%d", count),
		"--instance-type", instanceType,
		"--key-name", keyName,
		"--subnet-id", subnetID,
		"--security-group-ids", sgID,
		"--user-data", b64(userData),
		"--tag-specifications", tagSpec,
	}

	res, err := RunAWS(ctx, DefaultRetry, args...)
	if err != nil {
		return nil, err
	}

	resp, err := serialize.ParseJson[struct {
		Instances []struct {
			InstanceId string
		}
	}](res.Stdout)
	if err != nil {
		return nil, err
	}

	if len(resp.Instances) == 0 {
		return nil, fmt.Errorf("no instances launched")
	}

	ids := make([]string, len(resp.Instances))
	for i, instance := range resp.Instances {
		ids[i] = instance.InstanceId
	}
	return ids, nil
}

func ChangeInstanceTags(
	ctx context.Context,
	region string,
	ids []string,
	tags map[string]string,
) error {
	var tagList []string
	for k, v := range tags {
		tagList = append(tagList, fmt.Sprintf("Key=%s,Value=%s", k, v))
	}
	args := []string{
		"ec2", "create-tags",
		"--region", region,
		"--resources",
	}
	args = append(args, ids...)
	args = append(args, "--tags")
	args = append(args, tagList...)
	_, err := RunAWS(ctx, DefaultRetry, args...)
	return err
}

func RestartInstances(
	ctx context.Context,
	region string, ids []string,
) error {
	err := StopInstances(ctx, region, ids)
	if err != nil {
		return fmt.Errorf("failed to stop instances: %w", err)
	}
	err = WaitInstancesStopped(ctx, region, ids)
	if err != nil {
		return fmt.Errorf("failed to wait instances stopped: %w", err)
	}
	err = StartInstances(ctx, region, ids)
	if err != nil {
		return fmt.Errorf("failed to start instances: %w", err)
	}
	return nil
}

func RebootInstance(
	ctx context.Context,
	region string, ids []string,
) error {

	args := []string{
		"ec2", "reboot-instances",
		"--region", region,
		"--instance-ids",
	}
	args = append(args, ids...)

	_, err := RunAWS(ctx, DefaultRetry, args...)
	return err
}

func StopInstances(
	ctx context.Context,
	region string, ids []string,
) error {

	args := []string{
		"ec2", "stop-instances",
		"--region", region,
		"--instance-ids",
	}
	args = append(args, ids...)

	_, err := RunAWS(ctx, DefaultRetry, args...)
	return err
}

func StopInstancesByTags(
	ctx context.Context,
	region string,
	tags map[string]string,
) error {

	instances, err := DescribeInstancesByTags(ctx, region, tags)
	if err != nil {
		return err
	}
	ids := GetIDsFromInstances(instances)
	if len(ids) == 0 {
		return nil
	}
	return StopInstances(ctx, region, ids)
}

func WaitInstancesStopped(
	ctx context.Context,
	region string, ids []string,
) error {
	args := []string{
		"ec2", "wait", "instance-stopped",
		"--region", region,
		"--instance-ids",
	}
	args = append(args, ids...)
	_, err := RunAWS(ctx, DefaultRetry, args...)
	return err
}

func StartInstances(
	ctx context.Context,
	region string, ids []string,
) error {

	args := []string{
		"ec2", "start-instances",
		"--region", region,
		"--instance-ids",
	}
	args = append(args, ids...)

	_, err := RunAWS(ctx, DefaultRetry, args...)
	return err
}

func WaitInstancesRunning(
	ctx context.Context,
	region string, ids []string,
) error {
	args := []string{
		"ec2", "wait", "instance-running",
		"--region", region,
		"--instance-ids",
	}
	args = append(args, ids...)
	_, err := RunAWS(ctx, DefaultRetry, args...)
	return err
}

func TerminateInstances(
	ctx context.Context,
	region string, ids []string,
) error {

	args := []string{
		"ec2", "terminate-instances",
		"--region", region,
		"--instance-ids",
	}
	args = append(args, ids...)

	_, err := RunAWS(ctx, DefaultRetry, args...)
	return err
}

func TerminateInstancesByTags(
	ctx context.Context,
	region string,
	tags map[string]string,
) error {

	instances, err := DescribeInstancesByTags(ctx, region, tags)
	if err != nil {
		return err
	}
	ids := GetIDsFromInstances(instances)
	if len(ids) == 0 {
		return nil
	}
	return TerminateInstances(ctx, region, ids)
}
