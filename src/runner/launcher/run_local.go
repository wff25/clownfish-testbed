package main

import (
	"bufio"
	cryptorand "crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"clownfish/src/directpayload"
	"clownfish/src/network/v2"
	"clownfish/src/node"
	"clownfish/src/utils/serialize"
	"clownfish/src/worker"
)

const minOutputWaitTimeout = 2 * time.Minute
const oldContainerCleanupAttempts = 3
const oldContainerCleanupBackoff = 200 * time.Millisecond
const batchLocalPortBlockSize = 1000

func runLocal(
	config RunConfig,
	nodeConfig node.NodeConfig,
	workerConfig worker.WorkerConfig,
	networkConfig network.NetworkConfig,
	keys KeyPairs,
	dbDir, outputDir, logsDir string,
	waitSeconds int, noBuild, noLog, noStop bool,
) (err error) {
	if config.Prefix == "" {
		return fmt.Errorf("container_prefix is required")
	}
	totalNodes := nodeConfig.N
	useBridge := networkConfig.UseBridge
	var waitLogs sync.WaitGroup
	startedContainers := false
	cleanupNeeded := true

	defer func() {
		if !cleanupNeeded {
			return
		}
		if startedContainers && !noStop {
			if cleanupErr := stopContainersByPrefix(config.Prefix); cleanupErr != nil {
				log.Printf("cleanup: failed to stop containers for prefix %s: %v", config.Prefix, cleanupErr)
			}
		}
		if !noLog && !noStop {
			waitLogs.Wait()
		}
	}()

	if err := validateChangingParams(config.ChangingParamList); err != nil {
		return err
	}

	if !noBuild {
		if err := runCMDResult("docker", "build", "-f", "Dockerfile.node", "-t", config.DockerImage, "."); err != nil {
			return err
		}
	}

	if useBridge {
		out, err := exec.Command("docker", "network", "ls", "--filter", "name=clownfish-test", "--format", "{{.Name}}").Output()
		if err != nil {
			return fmt.Errorf("failed to list docker networks: %w", err)
		}
		networks := strings.Fields(string(out))
		found := slices.Contains(networks, "clownfish-test")
		if !found {
			if err := runCMDResult("docker", "network", "create", "clownfish-test"); err != nil {
				return err
			}
		}
	}

	if err := removeOldContainersWithRetry(config.Prefix); err != nil {
		return err
	}

	session := cryptorand.Text()
	nodeConfig.StartTime = time.Now().Add(time.Duration(waitSeconds) * time.Second).UnixNano()
	log.Println("start time =", time.Unix(0, nodeConfig.StartTime))

	netMode := "host"
	if useBridge {
		netMode = "clownfish-test"
	}
	for i := range totalNodes {
		name := fmt.Sprintf("%s%d", config.Prefix, i)
		nodeConfig.OutputDir = "/output/"
		nodeConfig.DBFile = fmt.Sprintf("/db/db_%d.db", i)
		nodeConfig.Seed1++
		nodeConfig.Seed2++

		workerConfig.OutputDir = "/output/"
		workerConfig.Seed1++
		workerConfig.Seed2++

		_, p2pPort, err := net.SplitHostPort(networkConfig.AddressList[i])
		if err != nil {
			return fmt.Errorf("invalid address format in network config: %w", err)
		}

		workerPort, err := strconv.Atoi(p2pPort)
		if err != nil {
			return fmt.Errorf("invalid address format in network config: %w", err)
		}
		workerPort++
		workerNetConfig := networkConfig
		workerNetConfig.AddressList = make([]string, len(networkConfig.AddressList))
		for j, addr := range networkConfig.AddressList {
			host, portStr, err := net.SplitHostPort(addr)
			if err != nil {
				return fmt.Errorf("invalid address format in network config: %w", err)
			}
			port, err := strconv.Atoi(portStr)
			if err != nil {
				return fmt.Errorf("invalid address format in network config: %w", err)
			}
			workerNetConfig.AddressList[j] = net.JoinHostPort(host, strconv.Itoa(port+1))
		}

		startConfig := node.StartConfig{
			Session:         session,
			ID:              i,
			Port:            p2pPort,
			WorkerPort:      strconv.Itoa(workerPort),
			NodeConfig:      nodeConfig,
			WorkerConfig:    workerConfig,
			WorkerNetConfig: workerNetConfig,
			NetworkConfig:   networkConfig,
			PubKey:          keys.PublicKey,
			KeyShare:        keys.KeyShares[i],
		}
		if nodeConfig.IsAngelfishConsensus() {
			startConfig.SupportPubKey = keys.SupportPublicKey
			startConfig.SupportKeyShare = keys.SupportKeyShares[i]
		}

		args := []string{
			"run", "-d", "--rm", "--name", name,
			"-e", "NODE_MODE=local",
			"-e", "START_CONFIG=" + string(serialize.JsonSerializeOneLine(startConfig)),
			"-v", dbDir + ":/db",
			"-v", outputDir + ":/output",
			"--network", netMode,
			config.DockerImage,
		}
		if err := runCMDSilentResult("docker", args...); err != nil {
			return fmt.Errorf("failed to start node %s, check the Docker image and local mounts", name)
		}
		startedContainers = true
		log.Println("Started node", name)
	}
	log.Println("All nodes started.")

	if !noLog {
		log.Println("Writing container logs...")
		for i := range totalNodes {
			name := fmt.Sprintf("%s%d", config.Prefix, i)
			logFile := filepath.Join(logsDir, name+".log")
			f, err := os.Create(logFile)
			if err != nil {
				log.Println("Failed to create log file for container", name, ":", err)
				continue
			}
			defer f.Close()

			cmd := exec.Command("docker", "logs", "-f", name)
			cmd.Stdout = f
			cmd.Stderr = f
			waitLogs.Go(func() {
				if err := cmd.Run(); err != nil {
					log.Println("Failed to write logs for container", name, ":", err)
				}
			})
		}
	}

	log.Println("Wait for outputs.")
	outputNodeIDs := aliveNodeIDs(nodeConfig)
	outputWaitTimeout := outputCollectionTimeout(waitSeconds, workerConfig)
	outputDeadline := time.Now().Add(outputWaitTimeout)
	if nodeConfig.DirectPayload() {
		outputDeadline = outputDeadline.Add(directpayload.Followup)
		if err := collectLocalDirectPayload(outputNodeIDs, outputDir, outputDeadline, nodeConfig); err != nil {
			return withFirstKeyError(logsDir, err)
		}
	} else {
		for _, i := range outputNodeIDs {
			outputFile := filepath.Join(outputDir, "output-"+strconv.Itoa(i)+".out")
			for {
				if _, err := os.Stat(outputFile); err == nil {
					log.Printf("Output from node %d found: %s\n", i, outputFile)
					break
				}
				if time.Now().After(outputDeadline) {
					return withFirstKeyError(logsDir, fmt.Errorf("timed out waiting %s for output from node %d (%s)", outputWaitTimeout, i, outputFile))
				}
				time.Sleep(2 * time.Second)
			}
		}
		log.Println("All outputs collected.")

		outputs := make([]worker.WorkerOutput, 0, len(outputNodeIDs))
		for _, i := range outputNodeIDs {
			outputFile := filepath.Join(outputDir, "output-"+strconv.Itoa(i)+".out")
			var output worker.WorkerOutput
			deadline := time.Now().Add(30 * time.Second)
			var lastErr error
			for {
				if err := serialize.ReadJsonFromFile(outputFile, &output); err == nil {
					break
				} else {
					lastErr = err
				}
				if time.Now().After(deadline) {
					return withFirstKeyError(logsDir, fmt.Errorf("timed out reading valid output from node %d (%s): %w", i, outputFile, lastErr))
				}
				time.Sleep(500 * time.Millisecond)
			}
			nodeE2E := 0.0
			if output.CommittedNum > 0 {
				nodeE2E = output.TotalLatency / float64(output.CommittedNum) / 1e6
			}
			log.Printf("Node %d: Committed %d transactions, TPS %f, E2E latency: %.3f ms, Time Used: %s\n",
				i, output.CommittedNum, float64(output.CommittedNum)/output.TimeUsed.Seconds(), nodeE2E, output.TimeUsed.String())
			outputs = append(outputs, output)
		}
		avgOutput, err := aggregateAndValidateWorkerOutputs(outputs)
		if err != nil {
			return withFirstKeyError(logsDir, err)
		}
		if err := serialize.WriteJsonToFile(filepath.Join(outputDir, "avg_output.out"), &avgOutput); err != nil {
			return withFirstKeyError(logsDir, fmt.Errorf("failed to write avg output: %w", err))
		}
		log.Printf("Throughput: %f tx/s, E2E latency: %.3f ms\n",
			avgOutput.ThroughputTPS, avgOutput.AvgE2ELatencyMs)
	}

	if !noStop {
		log.Println("Stopping containers...")
		if err := stopContainersByPrefix(config.Prefix); err != nil {
			return err
		}
	}

	if !noLog && !noStop {
		waitLogs.Wait()
	}
	cleanupNeeded = false

	log.Println("All done.")
	return nil
}

func runBatchLocal(config RunConfig, runningDir string, noBuild bool, fromExpIdx int) error {
	cwd, err := os.Getwd()
	if err != nil {
		return fmt.Errorf("failed to get current working directory: %w", err)
	}
	if !noBuild {
		if err := runCMDResult("docker", "build", "-f", "Dockerfile.node", "-t", config.DockerImage, "."); err != nil {
			return err
		}
	}

	if err := resetBatchSummaryArtifacts(cwd, runningDir); err != nil {
		return err
	}

	if len(config.ChangingParamList) == 0 {
		p := filepath.Join(runningDir, "default")
		if err := os.MkdirAll(p, 0755); err != nil {
			return fmt.Errorf("failed to create running sub-directory: %w", err)
		}
		args := []string{"-d", p}
		args = append(args, config.ConfigGenParam...)
		generateConfig(args, config)
		if err := config.Save(filepath.Join(cwd, p, "run.json")); err != nil {
			return fmt.Errorf("failed to save run config for %s: %w", p, err)
		}
		args = []string{"-d", p, "-noBuild"}
		args = append(args, config.RunParam...)
		if _, err := runErr(args); err != nil {
			return wrapExperimentFailure(cwd, runningDir, p, err)
		}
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
			return fmt.Errorf("failed to create running sub-directory: %w", err)
		}
		args := []string{"-d", p}
		for i, param := range config.ChangingParamList {
			args = append(args, param.Param, exp[i])
			args = append(args, conditionalParamsForValue(param, exp[i])...)
			for _, subParam := range param.SubParams {
				subValue, ok := selectedSubParamValue(subParam, expIdxList[expID][i])
				if !ok {
					continue
				}
				args = append(args, subParam.Param, subValue)
			}
		}
		args = append(args, config.ConfigGenParam...)
		isolationArgs, err := batchLocalIsolationArgs(expID, args)
		if err != nil {
			return fmt.Errorf("failed to build batch-local isolation args for %s: %w", p, err)
		}
		args = append(args, isolationArgs...)
		log.Println("running experiment with params:", args[2:])
		generateConfig(args, config)
		if err := config.Save(filepath.Join(cwd, p, "run.json")); err != nil {
			return fmt.Errorf("failed to save run config for %s: %w", p, err)
		}
		args = []string{"-d", p, "-noBuild"}
		args = append(args, config.RunParam...)
		if _, err := runErr(args); err != nil {
			return wrapExperimentFailure(cwd, runningDir, p, err)
		}

		outPath := filepath.Join(cwd, p, "output", "avg_output.out")
		err = serialize.ReadJsonFromFile(outPath, &Summary[expID].Value)
		if err != nil {
			return wrapExperimentFailure(cwd, runningDir, p, fmt.Errorf("failed to read experiment output file: %w", err))
		}
		Summary[expID].Params = displayParamList(config.ChangingParamList, expIdxList[expID], exp)
	}

	summaryPath := filepath.Join(cwd, runningDir, "summary.json")
	if err := serialize.WriteJsonToFile(summaryPath, &Summary); err != nil {
		return fmt.Errorf("failed to write summary file: %w", err)
	}
	log.Println("Batch run summary saved at:", summaryPath)
	return nil
}

func batchLocalIsolationArgs(expID int, configGenArgs []string) ([]string, error) {
	if hasFlag(configGenArgs, "-net.addressList") {
		return nil, nil
	}
	useBridge, err := boolFlagValue(configGenArgs, "-net.useBridge")
	if err != nil {
		return nil, err
	}
	if useBridge {
		return nil, nil
	}

	nodeCount, ok, err := intFlagValue(configGenArgs, "-N")
	if err != nil {
		return nil, err
	}
	if !ok || nodeCount <= 0 {
		return nil, nil
	}

	addressList, err := buildBatchLocalAddressList(expID, nodeCount)
	if err != nil {
		return nil, err
	}
	return []string{"-net.addressList", strings.Join(addressList, ",")}, nil
}

func buildBatchLocalAddressList(expID, nodeCount int) ([]string, error) {
	basePort := 10000 + expID*batchLocalPortBlockSize
	addresses := make([]string, 0, nodeCount)
	for i := range nodeCount {
		port := basePort + 2*i
		workerPort := port + 1
		if workerPort > 65535 {
			return nil, fmt.Errorf("port block for experiment %d exceeds valid range: node port %d worker port %d", expID, port, workerPort)
		}
		addresses = append(addresses, net.JoinHostPort("localhost", strconv.Itoa(port)))
	}
	return addresses, nil
}

func hasFlag(args []string, flag string) bool {
	for _, arg := range args {
		if arg == flag || strings.HasPrefix(arg, flag+"=") {
			return true
		}
	}
	return false
}

func intFlagValue(args []string, flag string) (int, bool, error) {
	for i, arg := range args {
		if arg == flag {
			if i+1 >= len(args) {
				return 0, false, fmt.Errorf("flag %s missing value", flag)
			}
			value, err := strconv.Atoi(args[i+1])
			if err != nil {
				return 0, false, fmt.Errorf("flag %s invalid integer value %q: %w", flag, args[i+1], err)
			}
			return value, true, nil
		}
		if strings.HasPrefix(arg, flag+"=") {
			value, err := strconv.Atoi(strings.TrimPrefix(arg, flag+"="))
			if err != nil {
				return 0, false, fmt.Errorf("flag %s invalid integer value %q: %w", flag, arg, err)
			}
			return value, true, nil
		}
	}
	return 0, false, nil
}

func boolFlagValue(args []string, flag string) (bool, error) {
	for i, arg := range args {
		if arg == flag {
			if i+1 >= len(args) {
				return false, fmt.Errorf("flag %s missing value", flag)
			}
			value, err := strconv.ParseBool(args[i+1])
			if err != nil {
				return false, fmt.Errorf("flag %s invalid boolean value %q: %w", flag, args[i+1], err)
			}
			return value, nil
		}
		if strings.HasPrefix(arg, flag+"=") {
			value, err := strconv.ParseBool(strings.TrimPrefix(arg, flag+"="))
			if err != nil {
				return false, fmt.Errorf("flag %s invalid boolean value %q: %w", flag, arg, err)
			}
			return value, nil
		}
	}
	return false, nil
}

func outputCollectionTimeout(waitSeconds int, workerConfig worker.WorkerConfig) time.Duration {
	timeout := minOutputWaitTimeout + time.Duration(waitSeconds)*time.Second
	// Watchdog timeout for collecting worker output.
	if strings.EqualFold(workerConfig.StatsMode, "timed") {
		durationSec := workerConfig.StatsDurationSec
		if durationSec <= 0 {
			durationSec = 30
		}
		timed := time.Duration(durationSec)*time.Second + time.Duration(waitSeconds)*time.Second + 2*time.Minute
		if timed > timeout {
			return timed
		}
		return timeout
	}
	if workerConfig.ArrivalRate <= 0 || workerConfig.TargetNum <= 0 {
		return timeout
	}

	estimated := time.Duration(float64(workerConfig.TargetNum) / workerConfig.ArrivalRate * float64(time.Second))
	if estimated <= 0 {
		return timeout
	}

	scaled := estimated * 6
	if scaled > timeout {
		return scaled
	}
	return timeout
}

func stopContainersByPrefix(prefix string) error {
	ids, err := listContainerIDsByPrefix(prefix)
	if err != nil {
		return err
	}
	if len(ids) == 0 {
		return nil
	}
	args := append([]string{"stop"}, ids...)
	if err := runCMDSilentResult("docker", args...); err != nil {
		return fmt.Errorf("failed to stop containers for prefix %s: %w", prefix, err)
	}
	return nil
}

func listContainerIDsByPrefix(prefix string) ([]string, error) {
	if prefix == "" {
		return nil, fmt.Errorf("container prefix is required")
	}
	out, err := exec.Command("docker", "ps", "-aq", "--filter", "name=^/"+regexp.QuoteMeta(prefix)+"[0-9]+$").Output()
	if err != nil {
		return nil, fmt.Errorf("failed to list existing containers for prefix %s: %w", prefix, err)
	}
	return strings.Fields(string(out)), nil
}

func removeOldContainersWithRetry(prefix string) error {
	var lastErr error
	for attempt := 1; attempt <= oldContainerCleanupAttempts; attempt++ {
		ids, err := listContainerIDsByPrefix(prefix)
		if err != nil {
			return err
		}
		if len(ids) == 0 {
			return nil
		}

		args := append([]string{"rm", "-f"}, ids...)
		if err := runCMDSilentResult("docker", args...); err == nil {
			return nil
		} else {
			lastErr = err
		}

		remainingIDs, err := listContainerIDsByPrefix(prefix)
		if err != nil {
			return err
		}
		if len(remainingIDs) == 0 {
			return nil
		}

		if attempt < oldContainerCleanupAttempts {
			time.Sleep(oldContainerCleanupBackoff)
		}
	}

	return fmt.Errorf("failed to remove old containers for prefix %s after %d attempts: %w", prefix, oldContainerCleanupAttempts, lastErr)
}

func withFirstKeyError(logsDir string, err error) error {
	if err == nil {
		return nil
	}
	firstKeyError := findFirstKeyError(logsDir)
	if firstKeyError == "" {
		return err
	}
	return fmt.Errorf("%w; first key error: %s", err, firstKeyError)
}

func findFirstKeyError(logsDir string) string {
	entries, err := os.ReadDir(logsDir)
	if err != nil {
		return ""
	}
	patterns := []string{
		"invalid node hash",
		"failed to verify",
		"panic",
		"timed out",
		"timeout",
		"fatal",
		"error",
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".log") {
			continue
		}
		path := filepath.Join(logsDir, entry.Name())
		f, err := os.Open(path)
		if err != nil {
			continue
		}
		scanner := bufio.NewScanner(f)
		scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
		lineNum := 0
		for scanner.Scan() {
			lineNum++
			line := scanner.Text()
			lineLower := strings.ToLower(line)
			for _, pattern := range patterns {
				if strings.Contains(lineLower, pattern) {
					f.Close()
					return fmt.Sprintf("%s:%d: %s", entry.Name(), lineNum, line)
				}
			}
		}
		f.Close()
	}
	return ""
}

func resetBatchSummaryArtifacts(cwd, runningDir string) error {
	for _, file := range []string{"summary.json"} {
		path := filepath.Join(cwd, runningDir, file)
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("failed to remove stale batch artifact %s: %w", path, err)
		}
	}
	return nil
}

type failedExperimentSnapshotMeta struct {
	FailedAt             string   `json:"failed_at"`
	ExperimentRelPath    string   `json:"experiment_rel_path"`
	FirstKeyError        string   `json:"first_key_error"`
	CopiedTargets        []string `json:"copied_targets"`
	MissingTargets       []string `json:"missing_targets"`
	DBExistsButNotCopied bool     `json:"db_exists_but_not_copied"`
}

func wrapExperimentFailure(cwd, runningDir, experimentPath string, runErr error) error {
	snapshotDir, snapshotErr := snapshotFailedExperiment(cwd, runningDir, experimentPath)
	baseErr := fmt.Errorf("experiment %s failed: %w", experimentPath, runErr)
	if snapshotErr != nil {
		return fmt.Errorf("%w; snapshot failed: %v", baseErr, snapshotErr)
	}
	return fmt.Errorf("%w; snapshot: %s", baseErr, snapshotDir)
}

func snapshotFailedExperiment(cwd, runningDir, experimentPath string) (string, error) {
	relPath, err := filepath.Rel(runningDir, experimentPath)
	if err != nil {
		relPath = experimentPath
	}
	timestamp := time.Now().Format("20060102-150405")
	snapshotRoot := filepath.Join(cwd, runningDir, "_failed_snapshots")
	snapshotDir := filepath.Join(snapshotRoot, timestamp+"__"+sanitizeSnapshotPath(relPath))
	if err := os.MkdirAll(snapshotDir, 0755); err != nil {
		return "", fmt.Errorf("failed to create snapshot directory %s: %w", snapshotDir, err)
	}

	experimentAbs := filepath.Join(cwd, experimentPath)
	meta := failedExperimentSnapshotMeta{
		FailedAt:          time.Now().Format(time.RFC3339Nano),
		ExperimentRelPath: relPath,
		FirstKeyError:     findFirstKeyError(filepath.Join(experimentAbs, "logs")),
	}

	targets := []struct {
		name  string
		isDir bool
	}{
		{name: "logs", isDir: true},
		{name: "output", isDir: true},
		{name: "run.json"},
		{name: "node.json"},
		{name: "worker.json"},
		{name: "network.json"},
		{name: "keys.json"},
	}

	for _, target := range targets {
		srcPath := filepath.Join(experimentAbs, target.name)
		dstPath := filepath.Join(snapshotDir, target.name)
		info, statErr := os.Stat(srcPath)
		if statErr != nil {
			if os.IsNotExist(statErr) {
				meta.MissingTargets = append(meta.MissingTargets, target.name)
				continue
			}
			return snapshotDir, fmt.Errorf("failed to stat snapshot target %s: %w", srcPath, statErr)
		}
		if target.isDir {
			if !info.IsDir() {
				return snapshotDir, fmt.Errorf("snapshot target %s expected directory but found file", srcPath)
			}
			if err := copyDirContents(srcPath, dstPath); err != nil {
				return snapshotDir, fmt.Errorf("failed to copy snapshot directory %s: %w", srcPath, err)
			}
		} else {
			if info.IsDir() {
				return snapshotDir, fmt.Errorf("snapshot target %s expected file but found directory", srcPath)
			}
			if err := copyFile(srcPath, dstPath); err != nil {
				return snapshotDir, fmt.Errorf("failed to copy snapshot file %s: %w", srcPath, err)
			}
		}
		meta.CopiedTargets = append(meta.CopiedTargets, target.name)
	}

	if _, err := os.Stat(filepath.Join(experimentAbs, "db")); err == nil {
		meta.DBExistsButNotCopied = true
	}

	metaPath := filepath.Join(snapshotDir, "snapshot_meta.json")
	if err := serialize.WriteJsonToFile(metaPath, &meta); err != nil {
		return snapshotDir, fmt.Errorf("failed to write snapshot meta %s: %w", metaPath, err)
	}

	return snapshotDir, nil
}

func sanitizeSnapshotPath(path string) string {
	cleaned := filepath.Clean(path)
	cleaned = strings.TrimPrefix(cleaned, "."+string(filepath.Separator))
	replacer := strings.NewReplacer(
		string(filepath.Separator), "__",
		"/", "__",
		"\\", "__",
		":", "_",
		" ", "_",
	)
	return replacer.Replace(cleaned)
}

func copyDirContents(srcDir, dstDir string) error {
	if err := os.MkdirAll(dstDir, 0755); err != nil {
		return err
	}
	entries, err := os.ReadDir(srcDir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		srcPath := filepath.Join(srcDir, entry.Name())
		dstPath := filepath.Join(dstDir, entry.Name())
		if entry.IsDir() {
			if err := copyDirContents(srcPath, dstPath); err != nil {
				return err
			}
			continue
		}
		if err := copyFile(srcPath, dstPath); err != nil {
			return err
		}
	}
	return nil
}

func copyFile(srcPath, dstPath string) error {
	srcFile, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer srcFile.Close()

	info, err := srcFile.Stat()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dstPath), 0755); err != nil {
		return err
	}
	dstFile, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, info.Mode().Perm())
	if err != nil {
		return err
	}
	defer dstFile.Close()

	if _, err := io.Copy(dstFile, srcFile); err != nil {
		return err
	}
	return nil
}
