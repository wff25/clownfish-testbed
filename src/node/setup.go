package node

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strconv"
	"time"

	"clownfish/src/directpayload"
	"clownfish/src/network/v2"
	thressign "clownfish/src/utils/thresSign"
	"clownfish/src/utils/thresSign/aggregatebls"
	"clownfish/src/utils/thresSign/tbls"
	"clownfish/src/worker"
	"go.dedis.ch/kyber/v4/share"
)

func (n *Node) SetName(name string) {
	n.name = name
	n.log.SetPrefix(name + ": ")
	if n.config.LogLevel > 2 {
		n.log.Println("[INFO] Node name set to", name)
	}
}

func (n *Node) SetConfig(config NodeConfig, workerConfig worker.WorkerConfig, workerNetConfig, networkConfig network.NetworkConfig) {
	n.config = config
	n.networkConfig = networkConfig
	n.workerConfig = workerConfig
	n.workerNetConfig = workerNetConfig
	n.random = rand.New(rand.NewPCG(uint64(config.Seed1), uint64(config.Seed2)))
}

func (n *Node) SetThresSign(pubKeyBytes, keyShareBytes []byte, session string) error {
	if session == "" {
		return errors.New("missing consensus session")
	}
	if err := n.config.ValidateMultiLeaderBroadcast(); err != nil {
		return err
	}
	if err := n.config.ValidateByzantineConfig(); err != nil {
		return err
	}
	recoveryProtocol := n.config.Consensus == "sailfish" || isOrdinaryClownfish(n.config.Consensus) || n.config.Consensus == "clownfish_tc"

	mtd := tbls.NewTBLS(nil, nil)
	pubKey, err := mtd.DecodePubKey(pubKeyBytes)
	if err != nil {
		return err
	}
	keyShare, err := mtd.DecodeKeyShare(keyShareBytes)
	if err != nil {
		return err
	}
	n.thressign = thressign.NewThresSignContext(mtd, pubKey, keyShare)
	expectedThreshold, thresholdErr := n.config.ActualThreshold()
	if thresholdErr != nil {
		return thresholdErr
	}
	if pubKey.N != n.config.N || pubKey.Poly.Threshold() != expectedThreshold || keyShare.I < 1 || keyShare.I > pubKey.N {
		return errors.New("CBC startup committee/threshold/key index mismatch")
	}
	if n.networkBase != nil && (n.networkBase.N() != pubKey.N || keyShare.I != n.networkBase.I()+1) {
		return errors.New("CBC loaded share index does not match node ID")
	}
	if !pubKey.Poly.Check((*share.PriShare)(keyShare)) {
		return errors.New("CBC private share does not match public polynomial")
	}
	if recoveryProtocol {
		if err := n.bindAuthContext(pubKey, pubKey.N, expectedThreshold, session); err != nil {
			return err
		}
	}
	n.thressign.CBC, err = tbls.NewCBCCrypto(mtd, pubKey, session)
	if err != nil {
		return err
	}
	if recoveryProtocol {
		var crypto thressign.RecoveryCrypto
		var err error
		if n.config.Consensus == "sailfish" || n.config.Consensus == "clownfish_tc" {
			crypto, err = tbls.NewSailfishRecoveryCrypto(mtd, pubKey)
		} else {
			crypto, err = tbls.NewRecoveryCrypto(mtd, pubKey)
		}
		if err != nil {
			return err
		}
		n.thressign.Recovery = crypto
	}

	return nil
}

func (n *Node) bindAuthContext(public interface{ MarshalBinary() ([]byte, error) }, committeeSize, threshold int, session string) error {
	material, err := public.MarshalBinary()
	if err != nil {
		return err
	}
	committee := fmt.Sprintf("%x", sha256.Sum256(material))
	auth, err := thressign.NewAuthContext(session, committee, committeeSize, threshold)
	if err != nil {
		return err
	}
	if err := n.thressign.BindAuthContext(auth); err != nil {
		return err
	}
	return nil
}

func (n *Node) SetSupportSign(pubKeyBytes []byte, keyShareBytes []byte) error {
	if len(pubKeyBytes) == 0 || len(keyShareBytes) == 0 {
		return errors.New("missing Angelfish support aggregate signature keys")
	}
	mtd := aggregatebls.NewAggregateBLS(nil, nil)
	pubKey, err := mtd.DecodePubKey(pubKeyBytes)
	if err != nil {
		return err
	}
	keyShare, err := mtd.DecodeKeyShare(keyShareBytes)
	if err != nil {
		return err
	}
	if pubKey.N != n.config.N || !thressign.ValidThreshold(n.config.N, n.config.F, pubKey.Threshold) {
		return errors.New("Angelfish support committee/threshold mismatch")
	}
	if keyShare.ID < 0 || keyShare.ID >= pubKey.N || (n.networkBase != nil && keyShare.ID != n.networkBase.I()) {
		return errors.New("Angelfish support key index mismatch")
	}
	n.supportSign = thressign.NewThresSignContext(mtd, pubKey, keyShare)
	crypto, err := aggregatebls.NewSupportCrypto(mtd, pubKey)
	if err != nil {
		return err
	}
	n.supportSign.Support = crypto
	return nil
}

func (n *Node) StartDataBase() error {
	database, err := NewDataBase(n.config.DBFile, n.log, n.config.LogLevel)
	if err != nil {
		if n.config.LogLevel > 0 {
			n.log.Println("[ERROR] Failed to create database:", err)
		}
		return err
	}
	n.database = database
	return nil
}

func (n *Node) AddNeighbor(address string) {
	if !slices.Contains(n.neighbors, address) {
		n.neighbors = append(n.neighbors, address)
		if n.config.LogLevel > 2 {
			n.log.Println("[INFO] Added neighbor:", address)
		}
	} else if n.config.LogLevel > 1 {
		n.log.Println("[WARN] Neighbor already exists:", address)
	}
}

func (n *Node) AddNeighbors(addresses []string) {
	for _, address := range addresses {
		n.AddNeighbor(address)
	}
	if n.config.LogLevel > 2 {
		n.log.Println("[INFO] Added", len(addresses), "neighbors")
	}
}

func (n *Node) StartNetwork(id int, port, workerPort string) error {
	n.p2pServer = network.NewServer(n.networkConfig, strconv.Itoa(id), port, n.p2pCh, n.config.LogLevel, n.log)
	err := n.p2pServer.Start()
	if err != nil {
		if n.config.LogLevel > 0 {
			n.log.Println("[ERROR] Failed to start P2P server:", err)
		}
		return err
	}
	n.networkBase = NewNetworkBase(n.p2pServer, n.config.N, id, n.log)
	if n.config.DirectPayload() {
		n.configureApplicationCensorship(id)
		if !n.crashed {
			n.proposalRuntime = directpayload.New(directpayload.Config{NodeID: id, PayloadBytes: n.config.PayloadBytes, WarmupViews: n.workerConfig.StatsWarmupRounds, Duration: time.Duration(n.workerConfig.StatsDurationSec) * time.Second, OutputDir: n.workerConfig.OutputDir, WindowHook: n.observeResourceWindow})
		}
		return nil
	}

	n.workerServer = network.NewServer(n.workerNetConfig, strconv.Itoa(id), workerPort, n.workerCh, n.config.LogLevel, n.log)
	err = n.workerServer.Start()
	if err != nil {
		if n.config.LogLevel > 0 {
			n.log.Println("[ERROR] Failed to start worker server:", err)
		}
		return err
	}
	if n.crashed {
		n.workerNetwork = nil
		n.proposalRuntime = nil
	} else {
		n.workerNetwork = NewWorkerNetwork(n.workerServer, id, n.config.N)
		n.configureApplicationCensorship(id)
		w := worker.NewWorker(id, n.config.N, n.config.F, n.workerConfig, n.workerNetwork, n.config.LogLevel, n.log)
		n.proposalRuntime = w

		if gated, ok := n.proposalRuntime.(interface{ SetAngelfishArrivalGate(bool) }); ok {
			gated.SetAngelfishArrivalGate(n.config.IsAngelfishConsensus())
		}
		if n.config.IsAngelfishConsensus() {
			if accounting, ok := n.proposalRuntime.(interface{ SetAngelfishLatencyAccounting(bool) }); ok {
				accounting.SetAngelfishLatencyAccounting(true)
			}
		}
	}
	if n.config.LogLevel > 2 {
		n.log.Println("[INFO] Node started with port", port, "and worker port", workerPort)
	}

	return nil
}
