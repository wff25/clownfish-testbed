package main

import (
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"

	"clownfish/src/consensus/component"
	"clownfish/src/network/v2"
	"clownfish/src/node"
	"clownfish/src/utils/serialize"
	thressign "clownfish/src/utils/thresSign"
	"clownfish/src/utils/thresSign/aggregatebls"
	"clownfish/src/utils/thresSign/tbls"
	"clownfish/src/worker"
)

func configGen(args []string) []string { return generateConfig(args, RunConfig{}) }

func generateConfig(args []string, run RunConfig) []string {
	nodeConfig := node.NodeConfigDefault
	networkConfig := network.NetworkConfigDefault
	workerConfig := worker.WorkerConfigDefault

	fSet := flag.NewFlagSet("configGen", flag.ExitOnError)

	// Node config
	fSet.IntVar(&nodeConfig.LogLevel, "logLevel", nodeConfig.LogLevel, "log level")
	fSet.StringVar(&nodeConfig.OutputDir, "outputDir", nodeConfig.OutputDir, "output directory")

	fSet.IntVar(&nodeConfig.N, "N", nodeConfig.N, "number of nodes")
	fSet.IntVar(&nodeConfig.F, "F", nodeConfig.F, "faulty nodes")
	scheduleSeed := fSet.Int64("leader.scheduleSeed", 0, "global permutation RR seed (explicit flag enables permutation)")
	scheduleFile := fSet.String("leader.scheduleFile", "", "frozen schedule.json; same exact list for all nodes and protocols")
	roleScheduleFile := fSet.String("leader.roleSchedule", "", "role cycle and region mapping in JSON")
	edgePolicy := component.DefaultDataEdgePolicy()
	fSet.IntVar(&edgePolicy.SelfCap, "clownfish.selfCap", edgePolicy.SelfCap, "self references per vertex (0 or 1)")
	fSet.IntVar(&edgePolicy.RandomCap, "clownfish.randomCap", edgePolicy.RandomCap, "additional random references (0 or 3)")
	roleFile := fSet.String("byzantine.roles", "", "JSON file with Byzantine and target replica IDs")
	fSet.StringVar(&nodeConfig.RoundSyncMode, "clownfish.roundSyncMode", "", "round synchronization: basic, newround_prev_round or newround_off")
	fSet.StringVar(&nodeConfig.Consensus, "consensus", nodeConfig.Consensus, "consensus algorithm")
	fSet.IntVar(&nodeConfig.Timeout, "node.timeout", nodeConfig.Timeout, "timeout in milliseconds")
	fSet.BoolVar(&nodeConfig.UniformTimeout, "node.uniformTimeout", nodeConfig.UniformTimeout, "use node.timeout for all consensus timeout paths")
	fSet.IntVar(&nodeConfig.FastVoteTimeout, "node.fastVoteTimeout", nodeConfig.FastVoteTimeout, "fast vote timeout in milliseconds; 0 keeps protocol default")
	multiLeaderCountValue := fSet.String("node.multiLeaderCount", "", "multi-leader protocol leaders per round: integer, F, or 2F")
	fSet.BoolVar(&nodeConfig.MultiLeaderMainBalancedBroadcast, "node.multiLeaderMainBalancedBroadcast", false, "use Balanced broadcast only for multi_clownfish's main leader in each view")
	fSet.BoolVar(&nodeConfig.CrashEnabled, "crash.enabled", nodeConfig.CrashEnabled, "enable start-time crash/silent nodes")
	fSet.StringVar(&nodeConfig.WorkloadMode, "node.workloadMode", "worker", "workload source: worker or direct_payload")
	fSet.IntVar(&nodeConfig.PrimaryFetchRetryMS, "primary.fetchRetryMs", 0, "primary fetch batch reply window in milliseconds; default 300 ms")
	fSet.IntVar(&nodeConfig.PayloadBytes, "node.payloadBytes", 0, "direct application payload bytes per vertex")

	// Worker config
	fSet.Float64Var(&workerConfig.ArrivalRate, "worker.arrivalRate", workerConfig.ArrivalRate, "transaction arrival rate (tx/s)")
	fSet.IntVar(&workerConfig.FetchRetryMS, "worker.fetchRetryMs", 0, "worker fetch batch reply window in milliseconds; default 300 ms")
	fSet.IntVar(&workerConfig.ProposeSize, "worker.proposeSize", workerConfig.ProposeSize, "proposal size")

	fSet.IntVar(&workerConfig.OutputNum, "worker.outputNum", workerConfig.OutputNum, "output every outputNum committed transactions")
	fSet.IntVar(&workerConfig.TargetNum, "worker.targetNum", workerConfig.TargetNum, "target number of committed transactions in statsMode=target; ignored in statsMode=timed")
	fSet.StringVar(&workerConfig.OutputDir, "worker.outputDir", workerConfig.OutputDir, "worker output directory")
	fSet.StringVar(&workerConfig.StatsMode, "worker.statsMode", workerConfig.StatsMode, "stats mode: target, timed")
	fSet.IntVar(&workerConfig.StatsWarmupRounds, "worker.statsWarmupRounds", workerConfig.StatsWarmupRounds, "number of distinct committed rounds before timed stats start")
	fSet.IntVar(&workerConfig.StatsDurationSec, "worker.statsDurationSec", workerConfig.StatsDurationSec, "timed stats duration in seconds")

	// Network config

	fSet.BoolVar(&networkConfig.UseBridge, "net.useBridge", networkConfig.UseBridge, "whether to use bridge network (Docker only)")

	fSet.Func("net.addressList", "comma-separated list of node addresses", func(s string) error {
		networkConfig.AddressList = strings.Split(s, ",")
		return nil
	})

	// output config file paths
	configDir := fSet.String("d", "test", "config directory")
	nodeCfg := fSet.String("v", "node.json", "node config")
	workerCfg := fSet.String("w", "worker.json", "worker config")
	networkCfg := fSet.String("n", "network.json", "network config")
	keyFile := fSet.String("k", "keys.json", "key file")
	fSet.Parse(normalizeBoolFlagArgs(args, map[string]bool{
		"-node.multiLeaderMainBalancedBroadcast": true,
		"-node.uniformTimeout":                   true,
		"-crash.enabled":                         true,
		"-net.useBridge":                         true,
	}))
	fSet.Visit(func(f *flag.Flag) {
		if f.Name == "leader.scheduleSeed" {
			nodeConfig.ScheduleSeed = *scheduleSeed
			nodeConfig.LeaderPermutation = component.NewLeaderPermutation(nodeConfig.N, *scheduleSeed)
		}
	})
	if *scheduleFile != "" {
		schedule, err := loadFrozenSchedule(*scheduleFile, nodeConfig.N)
		if err != nil {
			log.Fatal("schedule: ", err)
			return nil
		}
		var explicitSeed bool
		fSet.Visit(func(f *flag.Flag) {
			if f.Name == "leader.scheduleSeed" {
				explicitSeed = true
			}
		})
		if explicitSeed && *scheduleSeed != schedule.Seed {
			log.Fatal("global schedule seed differs from frozen schedule")
			return nil
		}
		nodeConfig.ScheduleSeed = schedule.Seed
		nodeConfig.LeaderPermutation = schedule.Permutation
	}
	if *roleFile != "" {
		if err := serialize.ReadJsonFromFile(*roleFile, &nodeConfig.Censorship); err != nil {
			log.Fatal("roles: ", err)
			return nil
		}
	}
	if *roleScheduleFile != "" {
		nodeConfig.LeaderRoleSchedule = &component.RoleCycleConfig{}
		if err := serialize.ReadJsonFromFile(*roleScheduleFile, nodeConfig.LeaderRoleSchedule); err != nil {
			log.Fatal("role schedule: ", err)
		}
	}
	if nodeConfig.Consensus == "clownfish" || nodeConfig.Consensus == "clownfish_balance" || nodeConfig.Consensus == "clownfish_tc" {
		if err := component.ValidateDataEdgePolicy(edgePolicy); err != nil {
			log.Fatal(err)
		}
		nodeConfig.DataEdgePolicy = &edgePolicy
	} else if edgePolicy != component.DefaultDataEdgePolicy() {
		log.Fatal("optional data edges require single-leader Clownfish")
	}
	if err := nodeConfig.ValidateByzantineConfig(); err != nil {
		log.Fatal("config: ", err)
		return nil
	}
	if err := nodeConfig.ValidateWorkload(workerConfig); err != nil {
		log.Fatal("Error:", err)
		return nil
	}
	targetNumSpecified := false
	fSet.Visit(func(f *flag.Flag) {
		if f.Name == "worker.targetNum" {
			targetNumSpecified = true
		}
	})
	if strings.EqualFold(workerConfig.StatsMode, "timed") && targetNumSpecified {
		log.Println("Warn: worker.targetNum is ignored when worker.statsMode=timed; timed output uses worker.statsWarmupRounds and worker.statsDurationSec")
	}
	if err := node.ValidateConsensus(nodeConfig.Consensus); err != nil {
		log.Fatal("Error:", err)
		return nil
	}
	if err := nodeConfig.ValidateMultiLeaderBroadcast(); err != nil {
		log.Fatal("Error:", err)
		return nil
	}
	if *multiLeaderCountValue != "" {
		count, err := node.ParseMultiLeaderCount(*multiLeaderCountValue, nodeConfig.F)
		if err != nil {
			log.Fatal("Error:", err)
			return nil
		}
		nodeConfig.MultiLeaderCount = count
	}
	if nodeConfig.Consensus == "multi_sailfish" || nodeConfig.Consensus == "multi_clownfish" {
		if nodeConfig.MultiLeaderCount <= 0 {
			log.Fatal("Error: node.multiLeaderCount is required for", nodeConfig.Consensus)
			return nil
		}
		if nodeConfig.MultiLeaderCount > nodeConfig.N {
			log.Fatal("Error: node.multiLeaderCount must be <= N for", nodeConfig.Consensus)
			return nil
		}
	}

	if err := nodeConfig.ConfigureCrashes(remoteRegions(run)); err != nil {
		log.Fatal(err)
	}

	if run.Prefix == "" {
		run.Prefix = "clownfish_node-"
	}
	if len(networkConfig.AddressList) == 0 {
		networkConfig.AddressList = make([]string, nodeConfig.N)
		for i := 0; i < nodeConfig.N; i++ {
			if networkConfig.UseBridge {
				networkConfig.AddressList[i] = net.JoinHostPort(fmt.Sprintf("%s%d", run.Prefix, i), "8080")
			} else {
				networkConfig.AddressList[i] = "localhost:" + fmt.Sprintf("%d", 10000+2*i)
			}
		}
	}

	cwd, err := os.Getwd()
	if err != nil {
		log.Fatal("Error getting current working directory:", err)
		return nil
	}
	os.MkdirAll(filepath.Join(cwd, *configDir), 0755)
	err = nodeConfig.Save(filepath.Join(cwd, *configDir, *nodeCfg))
	if err != nil {
		log.Fatal("Error saving node config:", err)
		return nil
	}
	err = workerConfig.Save(filepath.Join(cwd, *configDir, *workerCfg))
	if err != nil {
		log.Fatal("Error saving worker config:", err)
		return nil
	}
	err = networkConfig.Save(filepath.Join(cwd, *configDir, *networkCfg))
	if err != nil {
		log.Fatal("Error saving network config:", err)
		return nil
	}
	log.Println("Config files generated in", filepath.Join(cwd, *configDir))

	pubKeyBytes, keyShares, err := generateTBLSKeyBytes(nodeConfig.N, nodeConfig.F)
	if err != nil {
		log.Fatal("generating TBLS keys: ", err)
	}
	keyPairs := KeyPairs{PublicKey: pubKeyBytes, KeyShares: keyShares}
	if nodeConfig.IsAngelfishConsensus() {
		supportPubKeyBytes, supportShareBytes, err := generateAggregateBLSKeyBytes(nodeConfig.N, nodeConfig.F)
		if err != nil {
			log.Fatal("Error generating Angelfish aggregate_bls support keys:", err)
			return nil
		}
		keyPairs.SupportPublicKey = supportPubKeyBytes
		keyPairs.SupportKeyShares = supportShareBytes
	}

	if err := validateCBCKeyMaterial(nodeConfig.N, nodeConfig.F, keyPairs); err != nil {
		log.Fatal("generated key readback: ", err)
		return nil
	}
	err = serialize.WriteJsonToFile(filepath.Join(cwd, *configDir, *keyFile), keyPairs)
	if err != nil {
		log.Fatal("Error saving keys:", err)
		return nil
	}
	log.Println("TBLS keys generated in", filepath.Join(cwd, *configDir, *keyFile))

	log.Println("Configuration generation completed.")

	return fSet.Args()
}

func generateAggregateBLSKeyBytes(n, f int) ([]byte, [][]byte, error) {
	var method thressign.ThresSignMethod = aggregatebls.NewAggregateBLS(nil, nil)
	threshold, err := thressign.Threshold(n, f)
	if err != nil {
		return nil, nil, err
	}
	pubKey, keyShares, err := method.NewKeys(uint(n), uint(threshold))
	if err != nil {
		return nil, nil, err
	}
	bytes := make([][]byte, n)
	for i := range bytes {
		bytes[i], err = keyShares[i].(*aggregatebls.KeyShare).MarshalBinary()
		if err != nil {
			return nil, nil, err
		}
	}
	pubKeyBytes, err := pubKey.(*aggregatebls.PublicKey).MarshalBinary()
	if err != nil {
		return nil, nil, err
	}
	return pubKeyBytes, bytes, nil
}

func generateTBLSKeyBytes(n, f int) ([]byte, [][]byte, error) {
	threshold, err := thressign.Threshold(n, f)
	if err != nil {
		return nil, nil, err
	}
	var method thressign.ThresSignMethod = tbls.NewTBLS(nil, nil)
	pubKey, keyShares, err := method.NewKeys(uint(n), uint(threshold))
	if err != nil {
		return nil, nil, err
	}
	bytes := make([][]byte, n)
	for i := range bytes {
		bytes[i], err = keyShares[i].(*tbls.KeyShare).MarshalBinary()
		if err != nil {
			return nil, nil, err
		}
	}
	pubKeyBytes, err := pubKey.(*tbls.PublicKey).MarshalBinary()
	if err != nil {
		return nil, nil, err
	}
	return pubKeyBytes, bytes, nil
}

func normalizeBoolFlagArgs(args []string, boolFlags map[string]bool) []string {
	normalized := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if !boolFlags[arg] || i+1 >= len(args) {
			normalized = append(normalized, arg)
			continue
		}
		next := strings.ToLower(strings.TrimSpace(args[i+1]))
		if next == "true" || next == "false" {
			normalized = append(normalized, arg+"="+next)
			i++
			continue
		}
		normalized = append(normalized, arg)
	}
	return normalized
}
