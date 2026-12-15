package main

import (
	"context"
	cryptorand "crypto/rand"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"clownfish/src/directpayload"
	"clownfish/src/network/v2"
	"clownfish/src/node"
	"clownfish/src/runner/launcher/aws"
	"clownfish/src/utils/algorithm"
	"clownfish/src/utils/serialize"
	"clownfish/src/worker"
)

type Instance struct {
	Index int `json:"index"`

	ID     string `json:"id"`
	Region string `json:"region"`
	Type   string `json:"type"`

	PrivateIP  string `json:"private_ip"`
	PublicIP   string `json:"public_ip"`
	TimeOffset int64  `json:"time_offset"` // nanoseconds
}

func remoteNodeRegions(instances []Instance) map[int]string {
	regions := make(map[int]string, len(instances))
	for idx, ins := range instances {
		nodeID := ins.Index
		if nodeID == 0 && idx != 0 {
			nodeID = idx
		}
		regions[nodeID] = ins.Region
	}
	return regions
}

func remoteRegions(config RunConfig) []int {
	var ids []int
	for region, group := range config.AWSNodeConfigs {
		for range group.Num {
			ids = append(ids, region)
		}
	}
	return ids
}

func sendCtrlSync(ctrlNet *network.Server, address string, msgType int, payload []byte, timeout time.Duration) ([]byte, error) {
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	replyCh := make(chan []byte, 1)
	if err := ctrlNet.SendSyncContext(ctx, address, msgType, payload, replyCh); err != nil {
		return nil, err
	}
	select {
	case reply := <-replyCh:
		return reply, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func getRemoteNodeStatus(ctrlNet *network.Server, address string) (node.CtrlNodeStatus, error) {
	var status node.CtrlNodeStatus
	reply, err := sendCtrlSync(ctrlNet, address, node.CTRL_GET_NODE_STATUS, nil, 10*time.Second)
	if err != nil {
		return status, err
	}
	if len(reply) == 0 {
		return status, fmt.Errorf("empty node status reply")
	}
	if err := serialize.Deserialize(reply, &status); err != nil {
		return status, err
	}
	return status, nil
}

func remoteNodeStartedAfterStartTimeout(status node.CtrlNodeStatus) bool {
	if !status.StartRequested || !status.P2PServerReady || (status.WorkloadMode != "direct_payload" && !status.WorkerServerReady) || status.LastStartError != "" {
		return false
	}
	if status.Crashed {
		return true
	}
	return status.ProposalRuntimeReady
}

func remoteOutputDeadline(startTS int64, workerConfig worker.WorkerConfig, nodeConfig node.NodeConfig, outputWaitSeconds int) time.Time {
	duration := 10 * time.Minute
	if strings.EqualFold(workerConfig.StatsMode, "timed") {
		statsDuration := workerConfig.StatsDurationSec
		if statsDuration <= 0 {
			statsDuration = 30
		}
		grace := 5 * time.Minute
		if workerConfig.StatsWarmupRounds > 0 && nodeConfig.Timeout > 0 {
			warmupGrace := time.Duration(2*workerConfig.StatsWarmupRounds*nodeConfig.Timeout) * time.Millisecond
			if warmupGrace > grace {
				grace = warmupGrace
			}
		}
		duration = time.Duration(statsDuration)*time.Second + grace
	}
	if outputWaitSeconds > 0 {
		duration += time.Duration(outputWaitSeconds) * time.Second
	}
	return time.Unix(0, startTS).Add(duration)
}

func remoteSSHArgs(cwd string, config RunConfig, ins Instance, command string) []string {
	return []string{
		"-o", "StrictHostKeyChecking=no",
		"-o", "BatchMode=yes",
		"-o", "ConnectTimeout=8",
		"-o", "ConnectionAttempts=1",
		"ubuntu@" + ins.PublicIP,
		"-i", filepath.Join(cwd, config.KeyDir, ins.Region+"_"+config.ProjTagValue+".pem"),
		command,
	}
}

func waitRemoteSSHReady(cwd string, config RunConfig, instances []Instance) error {
	log.Println("Waiting for SSH to be ready...")
	type sshReadyResult struct {
		index int
		err   error
	}
	resultCh := make(chan sshReadyResult, len(instances))
	for i, ins := range instances {
		go func(i int, ins Instance) {
			var lastErr error
			var lastOut []byte
			for attempt := 0; attempt < 60; attempt++ {
				out, err := exec.Command("ssh", remoteSSHArgs(cwd, config, ins, "true")...).CombinedOutput()
				if err == nil {
					if attempt > 0 {
						log.Printf("SSH ready for node %d (%s:%s) after %d retries", i, ins.Region, ins.PublicIP, attempt)
					}
					resultCh <- sshReadyResult{index: i}
					return
				}
				lastErr = err
				lastOut = out
				if attempt%6 == 0 {
					log.Printf("Retrying SSH for node %d (%s:%s): %v, output: %s", i, ins.Region, ins.PublicIP, err, strings.TrimSpace(string(out)))
				}
				time.Sleep(5 * time.Second)
			}
			resultCh <- sshReadyResult{
				index: i,
				err:   fmt.Errorf("failed to wait SSH ready for node %d (%s:%s): %v, output: %s", i, ins.Region, ins.PublicIP, lastErr, strings.TrimSpace(string(lastOut))),
			}
		}(i, ins)
	}
	for range instances {
		result := <-resultCh
		if result.err != nil {
			return result.err
		}
	}
	return nil
}

func collectRemoteWorkerOutputs(ctrlNet *network.Server, instances []Instance, ctrlPort int, outputDir string, networkConfig network.NetworkConfig, nodeConfig node.NodeConfig, deadline time.Time) ([]worker.WorkerOutput, error) {
	type pollResult struct {
		index  int
		output *worker.WorkerOutput
		err    error
	}
	pending := make(map[int]Instance)
	for i, ins := range instances {
		if isCrashNodeID(nodeConfig, ins.Index) {
			continue
		}
		pending[i] = ins
	}
	outputsByIndex := make(map[int]worker.WorkerOutput)
	lastErrors := make(map[int]string)
	for len(pending) > 0 && time.Now().Before(deadline) {
		resultCh := make(chan pollResult, len(pending))
		for i, ins := range pending {
			go func(i int, ins Instance) {
				address := net.JoinHostPort(ins.PublicIP, strconv.Itoa(ctrlPort))
				reply, err := sendCtrlSync(ctrlNet, address, node.CTRL_GET_PROPOSAL_OUTPUT, nil, 10*time.Second)
				if err != nil {
					resultCh <- pollResult{index: i, err: err}
					return
				}
				if len(reply) == 0 {
					resultCh <- pollResult{index: i}
					return
				}
				var output worker.WorkerOutput
				if err := serialize.Deserialize(reply, &output); err != nil {
					resultCh <- pollResult{index: i, err: err}
					return
				}
				resultCh <- pollResult{index: i, output: &output}
			}(i, ins)
		}
		for range pending {
			result := <-resultCh
			if result.err != nil {
				lastErrors[result.index] = result.err.Error()
				continue
			}
			if result.output == nil {
				continue
			}
			ins := pending[result.index]
			outputFile := filepath.Join(outputDir, "output-"+strconv.Itoa(ins.Index)+".out")
			if err := serialize.WriteJsonToFile(outputFile, result.output); err != nil {
				return nil, fmt.Errorf("failed to write proposal output from node %d (%s:%s): %w", result.index, ins.Region, ins.PublicIP, err)
			}
			outputsByIndex[result.index] = *result.output
			delete(pending, result.index)
			delete(lastErrors, result.index)
		}
		if len(pending) > 0 {
			time.Sleep(3 * time.Second)
		}
	}
	if len(pending) > 0 {
		missing := make([]string, 0, len(pending))
		for i, ins := range pending {
			address := net.JoinHostPort(ins.PublicIP, strconv.Itoa(ctrlPort))
			status, err := getRemoteNodeStatus(ctrlNet, address)
			statusText := ""
			if err != nil {
				statusText = "status_error=" + err.Error()
			} else {
				statusText = fmt.Sprintf("status={start:%t p2p:%t worker:%t runtime:%t last_start_error:%q}",
					status.StartRequested, status.P2PServerReady, status.WorkerServerReady, status.ProposalRuntimeReady, status.LastStartError)
			}
			if lastErrors[i] != "" {
				statusText += " last_poll_error=" + lastErrors[i]
			}
			missing = append(missing, fmt.Sprintf("node %d(index %d %s:%s %s)", i, ins.Index, ins.Region, ins.PublicIP, statusText))
		}
		return nil, fmt.Errorf("timed out collecting proposal outputs before %s; missing: %s", deadline.Format(time.RFC3339), strings.Join(missing, "; "))
	}
	outputs := make([]worker.WorkerOutput, 0, len(outputsByIndex))
	for i := range instances {
		if output, ok := outputsByIndex[i]; ok {
			outputs = append(outputs, output)
		}
	}
	return outputs, nil
}

func runRemote(
	config RunConfig,
	nodeConfig node.NodeConfig,
	workerConfig worker.WorkerConfig,
	networkConfig network.NetworkConfig,
	keys KeyPairs,
	dbDir, outputDir, logsDir, cacheFile string,
	waitSeconds int, outputWaitSeconds int, noBuild, noInit, noLog, noDB, noStop, noReboot bool,
) error {
	totalNodes := algorithm.SumFunc(config.AWSNodeConfigs, func(c1, c2 AWSNodeConfig) AWSNodeConfig {
		return AWSNodeConfig{Num: c1.Num + c2.Num}
	}).Num
	if nodeConfig.N != totalNodes {
		return fmt.Errorf("N=%d does not match regional host count=%d; regenerate matching N/F/keys/network", nodeConfig.N, totalNodes)
	}

	if networkConfig.UseBridge {
		networkConfig.UseBridge = false
		log.Println("Warn: Bridge network is not supported in remote mode, will use host network.")
	}

	if err := validateChangingParams(config.ChangingParamList); err != nil {
		return err
	}

	if !noBuild {
		log.Println("Building docker image...")
		runCMD("docker", "buildx", "build",
			"-f", "Dockerfile.node",
			"--platform", "linux/amd64,linux/arm64",
			"-t", config.DockerImage,
			"--push", ".")
	}

	regions := make([]string, 0)
	for _, nodeConf := range config.AWSNodeConfigs {
		if !slices.Contains(regions, nodeConf.Region) {
			regions = append(regions, nodeConf.Region)
		}
	}
	lock := sync.Mutex{}
	errorCh := make(chan error, totalNodes)
	if !noInit {
		log.Println("Initializing remote regions...")
		err := remoteInitRegions(regions,
			config.VPCCIDR, config.SubnetCIDR, config.SubnetInterval, config.KeyName,
			config.ProjTagKey, config.ProjTagValue,
			config.CtrlPort, config.P2PPort,
			config.KeyDir)
		if err != nil {
			return fmt.Errorf("failed to initialize remote regions: %w", err)
		}
	}

	log.Println("Getting remote resources...")
	type Resource struct {
		VPCID    string            `json:"vpc_id"`
		SubnetID map[string]string `json:"subnet_id"` // az -> subnetID
		SGID     string            `json:"sg_id"`
		KeyPair  string            `json:"key_pair"`
	}
	regionResources := make(map[string]Resource)
	if cacheFile != "" {
		err := serialize.ReadJsonFromFile(cacheFile, &regionResources)
		if err != nil {
			log.Println("Failed to read cache file:", err)
		} else {
			log.Println("Loaded remote resources from cache file.")
		}
	}
	for _, region := range regions {
		go func(region string) {
			lock.Lock()
			if _, exists := regionResources[region]; exists {
				lock.Unlock()
				errorCh <- nil
				return
			}
			lock.Unlock()

			vpcs, err := aws.DescribeVPCByTag(context.Background(), region, config.ProjTagKey, config.ProjTagValue)
			if err != nil {
				errorCh <- fmt.Errorf("failed to describe VPC in region %s: %w", region, err)
				return
			}
			subnets, err := aws.DescribeSubnetByTag(context.Background(), region, vpcs[0].VpcId, config.ProjTagKey, config.ProjTagValue)
			if err != nil {
				errorCh <- fmt.Errorf("failed to describe Subnet in region %s: %w", region, err)
				return
			}
			sgs, err := aws.DescribeSecurityGroupByTag(context.Background(), region, vpcs[0].VpcId, config.ProjTagKey, config.ProjTagValue)
			if err != nil {
				errorCh <- fmt.Errorf("failed to describe Security Group in region %s: %w", region, err)
				return
			}

			lock.Lock()
			defer lock.Unlock()
			regionResources[region] = Resource{
				VPCID:    vpcs[0].VpcId,
				SubnetID: make(map[string]string),
				SGID:     sgs[0].GroupId,
				KeyPair:  config.KeyName,
			}
			for _, subnet := range subnets {
				regionResources[region].SubnetID[subnet.AvailabilityZone] = subnet.SubnetId
			}
			errorCh <- nil
		}(region)
	}
	for range regions {
		if err := <-errorCh; err != nil {
			return err
		}
	}

	log.Println("Starting/Restarting instances...")
	instances := make([]Instance, totalNodes)
	pos := 0
	getInstancesByRegion := func(region string) []Instance {
		res := make([]Instance, 0)
		for _, ins := range instances {
			if ins.Region == region {
				res = append(res, ins)
			}
		}
		return res
	}
	getInstanceIDs := func(insts []Instance) []string {
		ids := make([]string, len(insts))
		for i, ins := range insts {
			ids[i] = ins.ID
		}
		return ids
	}
	stopInstances := func() error {
		if noStop {
			return nil
		}
		log.Println("Stopping instances...")
		for _, region := range regions {
			go func(region string) {
				ins := getInstancesByRegion(region)
				err := aws.StopInstances(context.Background(), region, getInstanceIDs(ins))
				if err != nil {
					errorCh <- fmt.Errorf("failed to stop instances in region %s: %w", region, err)
					return
				}
				errorCh <- nil
			}(region)
		}
		for range regions {
			if err := <-errorCh; err != nil {
				return err
			}
		}
		log.Println("All instances stopped.")
		return nil
	}

	for _, nodeConf := range config.AWSNodeConfigs {
		go func(nodeConf AWSNodeConfig, startPos int) {
			ins, err := aws.DescribeInstancesByTags(context.Background(), nodeConf.Region, map[string]string{
				config.ProjTagKey: config.ProjTagValue,
				config.ExpTagKey:  config.ExpTagValue,
				"NodeAMI":         nodeConf.AMI,
				"NodeType":        nodeConf.Type,
			})
			if err != nil {
				errorCh <- fmt.Errorf("failed to describe instances in region %s: %w", nodeConf.Region, err)
				return
			}
			// Sort instances to keep replica IDs and keys stable across EC2 queries.
			slices.SortFunc(ins, func(a, b aws.InstanceInfo) int {
				return strings.Compare(a.InstanceId, b.InstanceId)
			})
			ids := aws.GetIDsFromInstances(ins)
			if len(ids) > nodeConf.Num {
				if nodeConfig.DirectPayload() {
					surplus := []string{}
					for i := nodeConf.Num; i < len(ins); i++ {
						if ins[i].State == "running" || ins[i].State == "pending" {
							surplus = append(surplus, ids[i])
						}
					}
					if len(surplus) > 0 {
						ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
						err := aws.StopInstances(ctx, nodeConf.Region, surplus)
						cancel()
						if err != nil {
							errorCh <- fmt.Errorf("stop surplus tagged instances: %w", err)
							return
						}
					}
				}
				ids = ids[:nodeConf.Num]
				ins = ins[:nodeConf.Num]
			}
			if len(ids) > 0 {
				runningIDs := make([]string, 0)
				stopedIDs := make([]string, 0)
				for i, instance := range ins {
					if instance.State == "running" {
						runningIDs = append(runningIDs, ids[i])
					} else {
						stopedIDs = append(stopedIDs, ids[i])
					}
				}
				if len(stopedIDs) > 0 {
					err = aws.StartInstances(context.Background(), nodeConf.Region, stopedIDs)
					if err != nil {
						errorCh <- fmt.Errorf("failed to restart instances in region %s: %w", nodeConf.Region, err)
						return
					}
				}
				if len(runningIDs) > 0 && !noReboot {
					err = aws.RebootInstance(context.Background(), nodeConf.Region, runningIDs)
					if err != nil {
						errorCh <- fmt.Errorf("failed to reboot instances in region %s: %w", nodeConf.Region, err)
						return
					}
				} else if len(runningIDs) > 0 {
					log.Printf("Skipping reboot for %d already-running instances in region %s\n", len(runningIDs), nodeConf.Region)
				}
			}
			if len(ins) < nodeConf.Num {
				AvailabilityZone, err := aws.OfferingZones(context.Background(), nodeConf.Region, nodeConf.Type)
				if err != nil {
					errorCh <- fmt.Errorf("failed to get availability zones in region %s: %w", nodeConf.Region, err)
					return
				}
				userData := fmt.Sprintf(userDataScript, config.DockerImage, "clownfish-node", "clownfish-node", strconv.Itoa(config.CtrlPort))
				newIDs, err := aws.RunInstances(context.Background(), nodeConf.Region,
					nodeConf.AMI, nodeConf.Type,
					regionResources[nodeConf.Region].KeyPair,
					regionResources[nodeConf.Region].SubnetID[AvailabilityZone[0]],
					regionResources[nodeConf.Region].SGID,
					userData,
					map[string]string{
						config.ProjTagKey: config.ProjTagValue,
						config.ExpTagKey:  config.ExpTagValue,
						"NodeAMI":         nodeConf.AMI,
						"NodeType":        nodeConf.Type,
					},
					nodeConf.Num-len(ins))
				if err != nil {
					errorCh <- fmt.Errorf("failed to run instances in region %s: %w", nodeConf.Region, err)
					return
				}
				ids = append(ids, newIDs...)
			}
			if len(ids) != nodeConf.Num {
				errorCh <- fmt.Errorf("not enough instances in region %s: have %d, need %d", nodeConf.Region, len(ids), nodeConf.Num)
				return
			}
			for i := range nodeConf.Num {
				instances[startPos+i].Index = startPos + i
				instances[startPos+i].ID = ids[i]
				instances[startPos+i].Region = nodeConf.Region
				instances[startPos+i].Type = nodeConf.Type
			}
			errorCh <- nil
		}(nodeConf, pos)

		pos += nodeConf.Num
	}
	for range config.AWSNodeConfigs {
		if err := <-errorCh; err != nil {
			return err
		}
	}

	supplementFinished := false
	if nodeConfig.DirectPayload() {
		defer func() {
			if !supplementFinished {
				noStop = false
				if err := stopInstances(); err != nil {
					log.Printf("direct payload error cleanup failed: %v", err)
				}
			}
		}()
	}

	log.Println("Changing instance names...")
	for i, ins := range instances {
		go func(i int, ins Instance) {
			err := aws.ChangeInstanceTags(context.Background(), ins.Region, []string{ins.ID}, map[string]string{
				"Name": fmt.Sprintf("%s:%s:%s_%d", config.ProjTagValue, config.ExpTagValue, ins.Region, i),
			})
			if err != nil {
				errorCh <- fmt.Errorf("failed to change instance name for node %d (%s:%s): %w", i, ins.Region, ins.ID, err)
				return
			}
			errorCh <- nil
		}(i, ins)
	}
	for range instances {
		if err := <-errorCh; err != nil {
			return err
		}
	}

	log.Println("Waiting for public IPs...")
	networkConfig.AddressList = make([]string, totalNodes)
	ipDeadline := time.Now().Add(5 * time.Minute)
	for _, region := range regions {
		hasPublicIP := 0
		ins := getInstancesByRegion(region)
		for hasPublicIP < len(ins) {
			if nodeConfig.DirectPayload() && time.Now().After(ipDeadline) {
				return fmt.Errorf("timed out waiting for public IPs")
			}
			insInfo, err := aws.DescribeInstancesByIDs(context.Background(), region, getInstanceIDs(ins))
			if err != nil {
				return fmt.Errorf("failed to describe instances in region %s: %w", region, err)
			}
			for _, info := range insInfo {
				idx := slices.IndexFunc(instances, func(ins Instance) bool {
					return ins.ID == info.InstanceId
				})
				if idx >= 0 {
					if instances[idx].PublicIP != "" {
						continue
					}
					instances[idx].PrivateIP = info.PrivateIp
					instances[idx].PublicIP = info.PublicIp
					log.Println("PublicIP for node", idx, "is", info.PublicIp)
					networkConfig.AddressList[instances[idx].Index] = net.JoinHostPort(instances[idx].PublicIP, strconv.Itoa(config.P2PPort))
					if info.PublicIp != "" {
						hasPublicIP++
					}
				}
			}
			if hasPublicIP < len(ins) {
				time.Sleep(3 * time.Second)
			}
		}
	}

	if nodeConfig.DirectPayload() {
		cwd, err := os.Getwd()
		if err != nil {
			return err
		}
		if err := refreshPayloadServices(cwd, config, instances, outputDir); err != nil {
			return err
		}
	}
	if noReboot && !nodeConfig.DirectPayload() {
		cwd, err := os.Getwd()
		if err != nil {
			return fmt.Errorf("failed to get current working directory: %v", err)
		}
		if err := waitRemoteSSHReady(cwd, config, instances); err != nil {
			return err
		}
		log.Println("Restarting remote node services without rebooting instances...")
		for i, ins := range instances {
			go func(i int, ins Instance) {
				out, err := exec.Command("ssh", remoteSSHArgs(cwd, config, ins, "sudo systemctl restart clownfish-node")...).CombinedOutput()
				if err != nil {
					errorCh <- fmt.Errorf("failed to restart remote node service for node %d (%s:%s): %v, output: %s", i, ins.Region, ins.PublicIP, err, strings.TrimSpace(string(out)))
					return
				}
				errorCh <- nil
			}(i, ins)
		}
		for range instances {
			if err := <-errorCh; err != nil {
				return err
			}
		}
	}

	log.Println("Waiting for nodes to be running...")
	netConfig := network.NetworkConfigDefault
	netConfig.Retry = 0
	ctrlNet := network.NewServer(netConfig, "ctrl", "", nil, 1, log.Default())
	for i, ins := range instances {
		go func(i int, ins Instance) {
			retryTimes := 200
			for t := range retryTimes {
				replyCh := make(chan []byte, 1)
				err := ctrlNet.Send(net.JoinHostPort(ins.PublicIP, strconv.Itoa(config.CtrlPort)),
					node.CTRL_GET_TIME,
					nil, replyCh)
				if err != nil {
					errorCh <- fmt.Errorf("failed to send message to node %d (%s:%s): %w", i, ins.Region, ins.PublicIP, err)
					return
				}
				reply := <-replyCh

				if reply != nil {
					log.Printf("Node %d (%s:%s) is running\n", i, ins.Region, ins.PublicIP)
					break
				} else if t == retryTimes-1 {
					errorCh <- fmt.Errorf("failed to wait node %d (%s:%s) running", i, ins.Region, ins.PublicIP)
					return
				} else if t%5 == 0 {
					log.Printf("Retrying to wait node %d (%s:%s) running...\n", i, ins.Region, ins.PublicIP)
				}
				time.Sleep(3 * time.Second)
			}
			errorCh <- nil
		}(i, ins)
	}
	for range instances {
		if err := <-errorCh; err != nil {
			return err
		}
	}

	// Set network conditions.
	cwd, err := os.Getwd()
	if err != nil {
		return fmt.Errorf("failed to get current working directory: %v", err)
	}
	if err := waitRemoteSSHReady(cwd, config, instances); err != nil {
		return err
	}
	tcCmd := trafficControlCommand(config)
	if nodeConfig.DirectPayload() {
		tcCmd += "\nsudo tc -j -s class show dev \"$DEV\"\n"
	}
	log.Println("Setting network conditions...")
	for i, ins := range instances {
		go func(i int, ins Instance) {
			t := 5
		retry:
			out, err := exec.Command("ssh", remoteSSHArgs(cwd, config, ins, tcCmd)...).CombinedOutput()
			if err != nil {
				if t > 0 {
					t--
					time.Sleep(3 * time.Second)
					log.Printf("failed to set network conditions for node %d (%s:%s), retrying...: %v, output: %s", i, ins.Region, ins.PublicIP, err, strings.TrimSpace(string(out)))
					goto retry
				}
				errorCh <- fmt.Errorf("failed to set network conditions for node %d (%s:%s): %v, output: %s", i, ins.Region, ins.PublicIP, err, strings.TrimSpace(string(out)))
				return
			}
			if nodeConfig.DirectPayload() {
				if err := writeAtomicJSON(filepath.Join(outputDir, fmt.Sprintf("tc-%d.json", ins.Index)), map[string]any{"node_id": ins.Index, "command": tcCmd, "class_snapshot": string(out), "captured_at": time.Now().UTC().Format(time.RFC3339Nano)}); err != nil {
					errorCh <- err
					return
				}
			}

			errorCh <- nil
		}(i, ins)
	}
	for range instances {
		if err := <-errorCh; err != nil {
			return err
		}
	}

	log.Println("Synchronizing time...")
	for i, ins := range instances {
		go func(i int, ins Instance) {
			retryTimes := 100
			successtimes := 0
			instances[i].TimeOffset = 0
			for t := range retryTimes {
				startTime := time.Now()
				replyCh := make(chan []byte, 1)
				err := ctrlNet.Send(net.JoinHostPort(ins.PublicIP, strconv.Itoa(config.CtrlPort)),
					node.CTRL_GET_TIME,
					nil, replyCh)
				if err != nil {
					errorCh <- fmt.Errorf("failed to get time from node %d (%s:%s): %w", i, ins.Region, ins.PublicIP, err)
					return
				}
				reply := <-replyCh

				if reply != nil {
					var remoteTime int64
					err = serialize.Deserialize(reply, &remoteTime)
					if err != nil {
						errorCh <- fmt.Errorf("failed to deserialize time from node %d (%s:%s): %w", i, ins.Region, ins.PublicIP, err)
						return
					}
					offset := remoteTime - (time.Now().UnixNano()+startTime.UnixNano())/2
					log.Printf("Get Node %d (%s:%s) time offset: %d ms\n", i, ins.Region, ins.PublicIP, offset/1e6)
					successtimes++
					instances[i].TimeOffset += offset
					if successtimes >= 3 {
						break
					}
				} else if t == retryTimes-1 {
					errorCh <- fmt.Errorf("no reply when getting time from node %d (%s:%s)", i, ins.Region, ins.PublicIP)
					return
				} else if t%10 == 0 {
					log.Printf("Retrying to get time from node %d (%s:%s)...\n", i, ins.Region, ins.PublicIP)
				}
				time.Sleep(3 * time.Second)
			}

			instances[i].TimeOffset /= int64(successtimes)
			log.Printf("Node %d (%s:%s) average time offset: %d ms\n", i, ins.Region, ins.PublicIP, instances[i].TimeOffset/1e6)
			errorCh <- nil
		}(i, ins)
	}
	for range instances {
		if err := <-errorCh; err != nil {
			return err
		}
	}

	serialize.WriteJsonToFile(filepath.Join(outputDir, "nodeInfo.json"), instances)

	// All replicas share one session.
	session := cryptorand.Text()
	startTS := time.Now().Add(time.Duration(waitSeconds) * time.Second).UnixNano()
	log.Println("start time =", time.Unix(0, startTS))

	log.Println("Starting consensus...")
	for i, ins := range instances {
		go func(i int, ins Instance) {
			thisNodeConfig := nodeConfig
			thisNodeConfig.StartTime = startTS + instances[i].TimeOffset
			thisNodeConfig.OutputDir = "/app/output"
			thisNodeConfig.DBFile = "/app/db/node-" + strconv.Itoa(i) + ".db"
			thisNodeConfig.Seed1 += i
			thisNodeConfig.Seed2 += i

			thisWorkerConfig := workerConfig
			thisWorkerConfig.OutputDir = "/app/output"
			thisWorkerConfig.Seed1 += i
			thisWorkerConfig.Seed2 += i

			thisNetworkConfig := networkConfig

			thisWorkerNetConfig := thisNetworkConfig
			thisWorkerNetConfig.AddressList = make([]string, len(networkConfig.AddressList))
			for j := range networkConfig.AddressList {
				host, portString, _ := net.SplitHostPort(networkConfig.AddressList[j])
				port, _ := strconv.Atoi(portString)
				thisWorkerNetConfig.AddressList[j] = net.JoinHostPort(host, strconv.Itoa(port+1))
			}

			startConfig := node.StartConfig{
				Session:         session,
				ID:              ins.Index,
				Port:            strconv.Itoa(config.P2PPort),
				WorkerPort:      strconv.Itoa(config.P2PPort + 1),
				NodeConfig:      thisNodeConfig,
				WorkerConfig:    thisWorkerConfig,
				WorkerNetConfig: thisWorkerNetConfig,
				NetworkConfig:   thisNetworkConfig,
				PubKey:          keys.PublicKey,
				KeyShare:        keys.KeyShares[ins.Index],
			}
			if thisNodeConfig.IsAngelfishConsensus() {
				startConfig.SupportPubKey = keys.SupportPublicKey
				startConfig.SupportKeyShare = keys.SupportKeyShares[ins.Index]
			}

			if nodeConfig.DirectPayload() {
				if err := writeAtomicJSON(filepath.Join(outputDir, fmt.Sprintf("effective-config-%d.json", ins.Index)), map[string]any{"node": thisNodeConfig, "worker": thisWorkerConfig, "network": thisNetworkConfig, "worker_network": thisWorkerNetConfig}); err != nil {
					errorCh <- err
					return
				}
			}
			payload := serialize.JsonSerializeOneLine(startConfig)
			reply, err := sendCtrlSync(ctrlNet,
				net.JoinHostPort(ins.PublicIP, strconv.Itoa(config.CtrlPort)),
				node.CTRL_SET_CONFIG_AND_START,
				payload,
				2*time.Minute)
			if err != nil {
				address := net.JoinHostPort(ins.PublicIP, strconv.Itoa(config.CtrlPort))
				status, statusErr := getRemoteNodeStatus(ctrlNet, address)
				if statusErr == nil && remoteNodeStartedAfterStartTimeout(status) {
					log.Printf("Warn: start command to node %d (%s:%s) timed out waiting for reply, but status shows node started: crashed=%t p2p=%t worker=%t runtime=%t",
						ins.Index, ins.Region, ins.PublicIP, status.Crashed, status.P2PServerReady, status.WorkerServerReady, status.ProposalRuntimeReady)
					errorCh <- nil
					return
				}
				if statusErr != nil {
					errorCh <- fmt.Errorf("failed to send start command to node %d (%s:%s): %v; status check also failed: %v", i, ins.Region, ins.PublicIP, err, statusErr)
					return
				}
				errorCh <- fmt.Errorf("failed to send start command to node %d (%s:%s): %v", i, ins.Region, ins.PublicIP, err)
				return
			}
			if len(reply) != 0 {
				errorCh <- fmt.Errorf("node %d (%s:%s) failed to start: %s", i, ins.Region, ins.PublicIP, string(reply))
				return
			}
			errorCh <- nil
		}(i, ins)
	}
	for range instances {
		if err := <-errorCh; err != nil {
			return err
		}
	}

	logsCtx, logsCancel := context.WithCancel(context.Background())
	defer logsCancel()
	var waitLogs sync.WaitGroup
	if !noLog {
		log.Println("Writing logs...")
		for i := range totalNodes {
			name := fmt.Sprintf("%s%d", config.Prefix, i)
			logFile := filepath.Join(logsDir, name+".log")
			f, err := os.Create(logFile)
			if err != nil {
				log.Println("Failed to create log file for container", name, ":", err)
				continue
			}
			defer f.Close()

			cmd := exec.CommandContext(logsCtx, "ssh", "-o", "StrictHostKeyChecking=no",
				"ubuntu@"+instances[i].PublicIP,
				"-i", filepath.Join(cwd, config.KeyDir, instances[i].Region+"_"+config.ProjTagValue+".pem"),
				"sudo", "docker", "logs", "-f", "clownfish-node")
			cmd.Stdout = f
			cmd.Stderr = f
			waitLogs.Go(func() {
				if err := cmd.Run(); err != nil {
					if err.Error() != "exit status 1" {
						log.Println("Failed to write logs for container", name, ":", err)
					}
				}
			})
		}
	}

	log.Println("Waiting for outputs...")
	time.Sleep(time.Until(time.Unix(0, startTS)) + 3*time.Second)
	outputDeadline := remoteOutputDeadline(startTS, workerConfig, nodeConfig, outputWaitSeconds)
	if nodeConfig.DirectPayload() {
		outputDeadline = outputDeadline.Add(directpayload.Followup)
		if err := collectRemoteDirectPayload(ctrlNet, instances, config.CtrlPort, outputDir, outputDeadline, nodeConfig); err != nil {
			return err
		}
		logsCancel()
	} else {
		collectedOutputs, err := collectRemoteWorkerOutputs(ctrlNet, instances, config.CtrlPort, outputDir, networkConfig, nodeConfig, outputDeadline)
		if err != nil {
			return err
		}
		log.Println("All outputs collected.")

		type networkTrafficOutput struct {
			RecoverySnapshotUnixNS int64  `json:"recovery_snapshot_unix_ns,omitempty"`
			NodeID                 int    `json:"node_id"`
			Region                 string `json:"region"`

			AverageTrafficServerReceived float64 `json:"average_traffic_server_received"`
			AverageTrafficServerSent     float64 `json:"average_traffic_server_sent"`
			AverageTrafficClientSent     float64 `json:"average_traffic_client_sent"`
			AverageTrafficClientReceived float64 `json:"average_traffic_client_received"`

			AverageP2PTrafficServerReceived    float64 `json:"average_p2p_traffic_server_received"`
			AverageP2PTrafficServerSent        float64 `json:"average_p2p_traffic_server_sent"`
			AverageP2PTrafficClientSent        float64 `json:"average_p2p_traffic_client_sent"`
			AverageP2PTrafficClientReceived    float64 `json:"average_p2p_traffic_client_received"`
			AverageWorkerTrafficServerReceived float64 `json:"average_worker_traffic_server_received"`
			AverageWorkerTrafficServerSent     float64 `json:"average_worker_traffic_server_sent"`
			AverageWorkerTrafficClientSent     float64 `json:"average_worker_traffic_client_sent"`
			AverageWorkerTrafficClientReceived float64 `json:"average_worker_traffic_client_received"`

			ChainSize int64 `json:"chain_size"`
		}
		trafficOutputs := make([]networkTrafficOutput, 0, totalNodes)
		for i, ins := range instances {
			if isCrashNodeID(nodeConfig, ins.Index) {
				continue
			}
			replyCh := make(chan []byte, 1)
			err := ctrlNet.Send(net.JoinHostPort(ins.PublicIP, strconv.Itoa(config.CtrlPort)),
				node.CTRL_GET_DATA_COLLECT,
				nil, replyCh)
			if err != nil {
				log.Printf("failed to get network traffic from node %d (%s:%s): %v", i, ins.Region, ins.PublicIP, err)
				continue
			}
			reply := <-replyCh
			if len(reply) == 0 {
				log.Printf("empty network traffic output from node %d (%s:%s)", i, ins.Region, ins.PublicIP)
				continue
			}
			var traffic networkTrafficOutput
			if err := serialize.Deserialize(reply, &traffic); err != nil {
				log.Printf("failed to deserialize network traffic from node %d (%s:%s): %v", i, ins.Region, ins.PublicIP, err)
				continue
			}
			traffic.NodeID = ins.Index
			traffic.Region = ins.Region
			trafficOutputs = append(trafficOutputs, traffic)
		}
		if err := serialize.WriteJsonToFile(filepath.Join(outputDir, "network_traffic.out"), &trafficOutputs); err != nil {
			log.Printf("failed to write network traffic output: %v", err)
		}

		logsCancel()

		outputs := collectedOutputs
		for i, output := range outputs {
			nodeE2E := 0.0
			if output.CommittedNum > 0 {
				nodeE2E = output.TotalLatency / float64(output.CommittedNum) / 1e6
			}
			log.Printf("Node %d: Committed %d transactions, TPS %f, E2E latency: %.3f ms, Time Used: %s\n",
				i, output.CommittedNum, float64(output.CommittedNum)/output.TimeUsed.Seconds(), nodeE2E, output.TimeUsed.String())
		}
		avgOutput, err := aggregateAndValidateWorkerOutputs(outputs)
		if err != nil {
			return err
		}
		if err := serialize.WriteJsonToFile(filepath.Join(outputDir, "avg_output.out"), &avgOutput); err != nil {
			return fmt.Errorf("failed to write avg output: %w", err)
		}
		log.Printf("Throughput: %f tx/s, E2E latency: %.3f ms\n",
			avgOutput.ThroughputTPS, avgOutput.AvgE2ELatencyMs)
	}

	if err := stopInstances(); err != nil {
		return err
	}

	waitLogs.Wait()

	supplementFinished = true
	log.Println("All done.")
	return nil
}

func runBatchRemote(config RunConfig, runningDir string, noBuild, noInit, noReboot bool, fromExpIdx int) error {
	cwd, err := os.Getwd()
	if err != nil {
		return fmt.Errorf("failed to get current working directory: %w", err)
	}

	if !noBuild {
		log.Println("Building docker image...")
		runCMD("docker", "buildx", "build",
			"-f", "Dockerfile.node",
			"--platform", "linux/amd64,linux/arm64",
			"-t", config.DockerImage,
			"--push", ".")
	}

	regions := make([]string, 0)
	for _, nodeConf := range config.AWSNodeConfigs {
		if !slices.Contains(regions, nodeConf.Region) {
			regions = append(regions, nodeConf.Region)
		}
	}
	lock := sync.Mutex{}
	errorCh := make(chan error, len(regions))
	if !noInit {
		log.Println("Initializing aws environment...")
		err := remoteInitRegions(regions,
			config.VPCCIDR, config.SubnetCIDR, config.SubnetInterval, config.KeyName,
			config.ProjTagKey, config.ProjTagValue,
			config.CtrlPort, config.P2PPort,
			config.KeyDir)
		if err != nil {
			return fmt.Errorf("failed to initialize remote regions: %w", err)
		}
	}

	log.Println("Getting remote resources...")
	type Resource struct {
		VPCID    string            `json:"vpc_id"`
		SubnetID map[string]string `json:"subnet_id"` // az -> subnetID
		SGID     string            `json:"sg_id"`
		KeyPair  string            `json:"key_pair"`
	}
	regionResources := make(map[string]Resource)
	for _, region := range regions {
		go func(region string) {
			vpcs, err := aws.DescribeVPCByTag(context.Background(), region, config.ProjTagKey, config.ProjTagValue)
			if err != nil {
				errorCh <- fmt.Errorf("failed to describe VPC in region %s: %w", region, err)
				return
			}
			subnets, err := aws.DescribeSubnetByTag(context.Background(), region, vpcs[0].VpcId, config.ProjTagKey, config.ProjTagValue)
			if err != nil {
				errorCh <- fmt.Errorf("failed to describe Subnet in region %s: %w", region, err)
				return
			}
			sgs, err := aws.DescribeSecurityGroupByTag(context.Background(), region, vpcs[0].VpcId, config.ProjTagKey, config.ProjTagValue)
			if err != nil {
				errorCh <- fmt.Errorf("failed to describe Security Group in region %s: %w", region, err)
				return
			}
			lock.Lock()
			defer lock.Unlock()
			regionResources[region] = Resource{
				VPCID:    vpcs[0].VpcId,
				SubnetID: make(map[string]string),
				SGID:     sgs[0].GroupId,
				KeyPair:  config.KeyName,
			}
			for _, subnet := range subnets {
				regionResources[region].SubnetID[subnet.AvailabilityZone] = subnet.SubnetId
			}
			errorCh <- nil
		}(region)
	}
	for range regions {
		if err := <-errorCh; err != nil {
			return err
		}
	}
	cacheFile := filepath.Join(cwd, runningDir, "remote_resources_cache.json")
	serialize.WriteJsonToFile(cacheFile, &regionResources)

	if len(config.ChangingParamList) == 0 {
		p := filepath.Join(runningDir, "default")
		if err := os.MkdirAll(p, 0755); err != nil {
			log.Println("Failed to create running sub-directory:", err)
			return nil
		}
		args := []string{"-d", p}
		args = append(args, config.ConfigGenParam...)
		generateConfig(args, config)
		config.Save(filepath.Join(cwd, p, "run.json"))
		args = []string{"-d", p, "-cache", cacheFile, "-noBuild", "-noInit"}
		if noReboot {
			args = append(args, "-noReboot")
		}
		args = append(args, config.RunParam...)
		run(args)
		return nil
	}
	expIdxList, expList := createParamList(config.ChangingParamList)

	Summary := make([]struct {
		Params []string        `json:"params"`
		Value  json.RawMessage `json:"value"`
	}, len(expList))
	for expID, exp := range expList {
		p := runningDir
		for i, param := range config.ChangingParamList {
			p = filepath.Join(p, fmt.Sprintf("%d%s-%s", expIdxList[expID][i], param.Param, exp[i]))
		}
		if expID < fromExpIdx {
			log.Printf("Skipping experiment %d with params %v\n", expID, exp)
			outPath := filepath.Join(cwd, p, "output", "avg_output.out")
			err := serialize.ReadJsonFromFile(outPath, &Summary[expID].Value)
			if err != nil {
				log.Println("Failed to read experiment output file:", err, "re-running the experiment...")
			} else {
				Summary[expID].Params = displayParamList(config.ChangingParamList, expIdxList[expID], exp)
				continue
			}
		}

		if err := os.MkdirAll(p, 0755); err != nil {
			log.Println("Failed to create running sub-directory:", err)
			return nil
		}
		args := append([]string(nil), config.ConfigGenParam...)
		args = append(args, "-d", p)
		for i, param := range config.ChangingParamList {
			if slices.Contains(config.ConfigGenParam, param.Param) {
				log.Println("Warn: parameter", param.Param, "is set in both ConfigGenParam and ChangingParamList; value in ChangingParamList will be used.")
			}
			args = append(args, param.Param, exp[i])
			conditionalArgs := conditionalParamsForValue(param, exp[i])
			for j := 0; j < len(conditionalArgs); j += 2 {
				if slices.Contains(config.ConfigGenParam, conditionalArgs[j]) {
					log.Println("Warn: conditional parameter", conditionalArgs[j], "is set in both ConfigGenParam and ChangingParamList; value in ChangingParamList will be used.")
				}
			}
			args = append(args, conditionalArgs...)
			for _, subParam := range param.SubParams {
				subValue, ok := selectedSubParamValue(subParam, expIdxList[expID][i])
				if !ok {
					continue
				}
				if slices.Contains(config.ConfigGenParam, subParam.Param) {
					log.Println("Warn: sub-parameter", subParam.Param, "is set in both ConfigGenParam and ChangingParamList; value in ChangingParamList will be used.")
				}
				args = append(args, subParam.Param, subValue)
			}
		}
		log.Println("running experiment with params:", args[2:])
		generateConfig(args, config)
		config.Save(filepath.Join(cwd, p, "run.json"))
		args = config.RunParam
		args = append(args, "-d", p, "-cache", cacheFile, "-noBuild", "-noInit", "-noStop")
		if noReboot {
			args = append(args, "-noReboot")
		}
		run(args)

		outPath := filepath.Join(cwd, p, "output", "avg_output.out")
		err := serialize.ReadJsonFromFile(outPath, &Summary[expID].Value)
		if err != nil {
			log.Println("Failed to read experiment output file:", err)
			return nil
		}
		Summary[expID].Params = displayParamList(config.ChangingParamList, expIdxList[expID], exp)
	}

	log.Println("Stopping all instances...")
	args := []string{"-remote", "-regions", strings.Join(regions, ","),
		"-tagKey", config.ProjTagKey, "-tagValue", config.ProjTagValue,
		"-expKey", config.ExpTagKey, "-expValue", config.ExpTagValue}
	stop(args)

	summaryPath := filepath.Join(cwd, runningDir, "summary.json")
	if err := serialize.WriteJsonToFile(summaryPath, &Summary); err != nil {
		log.Println("Failed to write summary file:", err)
		return nil
	}
	log.Println("Batch run summary saved at:", summaryPath)
	return nil
}
