package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"

	"clownfish/src/network/v2"
	"clownfish/src/node"
	"clownfish/src/utils/serialize"
	"clownfish/src/worker"
)

func run(args []string) []string {
	remainingArgs, err := runErr(args)
	if err != nil {
		log.Println("Failed to run experiment:", err)
		os.Exit(1)
	}
	return remainingArgs
}

func runErr(args []string) ([]string, error) {
	fSet := flag.NewFlagSet("run", flag.ExitOnError)
	configDir := fSet.String("d", "test", "config directory")
	configFile := fSet.String("c", "run.json", "run config file")
	nodeCfg := fSet.String("v", "node.json", "node config")
	workerCfg := fSet.String("w", "worker.json", "worker config")
	networkCfg := fSet.String("n", "network.json", "network config")
	keyFile := fSet.String("k", "keys.json", "key file")
	cacheFile := fSet.String("cache", "", "cache file for remote resources")
	waitSeconds := fSet.Int("wait", 10, "seconds to wait before starting nodes")
	outputWaitSeconds := fSet.Int("outputWait", 0, "extra seconds to wait for remote worker outputs after the computed deadline")
	noBuild := fSet.Bool("noBuild", false, "skip building docker image")
	noInit := fSet.Bool("noInit", false, "skipping initializing aws settings in remote mode")
	noLog := fSet.Bool("noLog", false, "disable logging container outputs")
	noDB := fSet.Bool("noDB", false, "disable get db from remote nodes")
	noStop := fSet.Bool("noStop", false, "do not stop containers or instances after the run")
	noReboot := fSet.Bool("noReboot", false, "do not reboot already-running instances in remote mode")
	fSet.Parse(args)

	cwd, err := os.Getwd()
	if err != nil {
		return nil, fmt.Errorf("failed to get current working directory: %w", err)
	}
	var config RunConfig
	if err := serialize.ReadJsonFromFile(filepath.Join(cwd, *configDir, *configFile), &config); err != nil {
		return nil, fmt.Errorf("failed to read run config: %w", err)
	}
	nodeConfig := node.NodeConfigDefault
	err = serialize.ReadJsonFromFile(filepath.Join(cwd, *configDir, *nodeCfg), &nodeConfig)
	if err != nil {
		return nil, fmt.Errorf("cannot read the node config file: %w", err)
	}
	workerConfig := worker.WorkerConfigDefault
	err = serialize.ReadJsonFromFile(filepath.Join(cwd, *configDir, *workerCfg), &workerConfig)
	if err != nil {
		return nil, fmt.Errorf("cannot read the worker config file: %w", err)
	}
	networkConfig := network.NetworkConfigDefault
	err = serialize.ReadJsonFromFile(filepath.Join(cwd, *configDir, *networkCfg), &networkConfig)
	if err != nil {
		return nil, fmt.Errorf("cannot read the network config file: %w", err)
	}
	var keys = KeyPairs{}
	if err := serialize.ReadJsonFromFile(filepath.Join(cwd, *configDir, *keyFile), &keys); err != nil {
		return nil, fmt.Errorf("failed to read key file: %w", err)
	}
	if len(keys.KeyShares) != nodeConfig.N {
		return nil, fmt.Errorf("number of key shares (%d) does not match number of nodes (%d)", len(keys.KeyShares), nodeConfig.N)
	}
	if nodeConfig.IsAngelfishConsensus() {
		if len(keys.SupportPublicKey) == 0 {
			return nil, fmt.Errorf("Angelfish key file is missing support_public_key")
		}
		if len(keys.SupportKeyShares) != nodeConfig.N {
			return nil, fmt.Errorf("number of Angelfish support key shares (%d) does not match number of nodes (%d)", len(keys.SupportKeyShares), nodeConfig.N)
		}
	}

	if err := validateRun(config, nodeConfig, workerConfig, networkConfig, keys); err != nil {
		return nil, err
	}

	log.Println("Generating and cleaning directories...")
	dbDir := filepath.Join(cwd, *configDir, "db")
	outputDir := filepath.Join(cwd, *configDir, "output")
	logsDir := filepath.Join(cwd, *configDir, "logs")
	os.MkdirAll(dbDir, 0755)
	os.MkdirAll(outputDir, 0755)
	os.MkdirAll(logsDir, 0755)

	entries, err := os.ReadDir(dbDir)
	if err != nil {
		return nil, fmt.Errorf("failed to read db directory: %w", err)
	}
	for _, e := range entries {
		path := filepath.Join(dbDir, e.Name())
		os.RemoveAll(path)
	}
	entries, err = os.ReadDir(outputDir)
	if err != nil {
		return nil, fmt.Errorf("failed to read output directory: %w", err)
	}
	for _, e := range entries {
		path := filepath.Join(outputDir, e.Name())
		os.RemoveAll(path)
	}
	entries, err = os.ReadDir(logsDir)
	if err != nil {
		return nil, fmt.Errorf("failed to read logs directory: %w", err)
	}
	for _, e := range entries {
		path := filepath.Join(logsDir, e.Name())
		os.RemoveAll(path)
	}

	if config.RemoteMode {
		err = runRemote(
			config, nodeConfig, workerConfig, networkConfig, keys,
			dbDir, outputDir, logsDir, *cacheFile,
			*waitSeconds, *outputWaitSeconds, *noBuild, *noInit, *noLog, *noDB, *noStop, *noReboot)
	} else {
		err = runLocal(
			config, nodeConfig, workerConfig, networkConfig, keys,
			dbDir, outputDir, logsDir,
			*waitSeconds, *noBuild, *noLog, *noStop)
	}
	if err != nil {
		return nil, err
	}

	return fSet.Args(), nil
}
