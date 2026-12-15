package node

import (
	"clownfish/src/network/v2"
	"clownfish/src/utils/randomTools"
	thressign "clownfish/src/utils/thresSign"
	"clownfish/src/worker"
	"log"
	"math/rand/v2"
	"os"
	"strconv"
	"sync"
)

type Node struct {
	consensusFetchStop func()
	consensusStopped   bool
	suppResources      resourceObserver
	name               string
	config             NodeConfig

	log        *log.Logger
	random     *rand.Rand
	ctrlServer *network.Server
	ctrlCh     chan *network.Message
	mainStopCh chan struct{}

	database    *DataBase
	thressign   *thressign.ThresSignContext
	supportSign *thressign.ThresSignContext

	networkConfig network.NetworkConfig
	neighbors     []string
	p2pServer     *network.Server
	p2pCh         chan *network.Message
	networkBase   *NetworkBase

	workerConfig    worker.WorkerConfig
	workerNetConfig network.NetworkConfig
	workerServer    *network.Server
	workerCh        chan *network.Message
	workerNetwork   *workerNetwork
	proposalRuntime worker.Runtime

	statusLock     sync.Mutex
	startRequested bool
	lastStartError string
	crashed        bool
}

func NewNode(name string) *Node {
	logger := log.New(os.Stdout, name+": ", log.LstdFlags)
	n := &Node{
		name:   name,
		config: NodeConfigDefault,

		log:        logger,
		random:     randomTools.NewRandom(),
		ctrlServer: nil,
		ctrlCh:     make(chan *network.Message, 1000),
		mainStopCh: make(chan struct{}),

		database:  nil,
		thressign: nil,

		networkConfig: network.NetworkConfigDefault,
		neighbors:     make([]string, 0),
		p2pServer:     nil,
		p2pCh:         make(chan *network.Message, 100000),
		networkBase:   nil,

		workerConfig:    worker.WorkerConfigDefault,
		workerNetConfig: network.NetworkConfigDefault,
		workerServer:    nil,
		workerCh:        make(chan *network.Message, 1000),
		workerNetwork:   nil,
		proposalRuntime: nil,
	}
	go n.main()
	return n
}

func (n *Node) StartCtrlServer(port string) error {
	n.ctrlServer = network.NewServer(network.NetworkConfigDefault, n.name, port, n.ctrlCh, n.config.LogLevel, n.log)
	err := n.ctrlServer.Start()
	if err != nil {
		if n.config.LogLevel > 0 {
			n.log.Println("[ERROR] Failed to start ctrl server:", err)
		}
		return err
	}
	if n.config.LogLevel > 2 {
		n.log.Println("[INFO] Node started ctrl server with port", port)
	}
	return nil
}

type StartConfig struct {
	Session         string                `json:"session"`
	ID              int                   `json:"id"`
	Port            string                `json:"port"`
	WorkerPort      string                `json:"worker_port"`
	NodeConfig      NodeConfig            `json:"node_config"`
	WorkerConfig    worker.WorkerConfig   `json:"worker_config"`
	WorkerNetConfig network.NetworkConfig `json:"worker_network_config"`
	NetworkConfig   network.NetworkConfig `json:"network_config"`
	PubKey          []byte                `json:"public_key"`
	KeyShare        []byte                `json:"key_share"`
	SupportPubKey   []byte                `json:"support_public_key,omitempty"`
	SupportKeyShare []byte                `json:"support_key_share,omitempty"`
}

func (n *Node) Start(startConfig StartConfig) error {
	if err := startConfig.NodeConfig.ValidateByzantineConfig(); err != nil {
		return err
	}
	if err := startConfig.NodeConfig.ValidateWorkload(startConfig.WorkerConfig); err != nil {
		return err
	}
	n.statusLock.Lock()
	n.startRequested = true
	n.lastStartError = ""
	n.statusLock.Unlock()

	n.SetName(strconv.Itoa(startConfig.ID))
	n.SetConfig(startConfig.NodeConfig, startConfig.WorkerConfig, startConfig.WorkerNetConfig, startConfig.NetworkConfig)
	n.crashed = n.config.IsCrashNode(startConfig.ID)
	if err := n.StartDataBase(); err != nil {
		if n.config.LogLevel > 0 {
			n.log.Println("[ERROR] Failed to start database:", err)
		}
		n.setLastStartError(err)
		return err
	}
	if err := n.StartNetwork(startConfig.ID, startConfig.Port, startConfig.WorkerPort); err != nil {
		if n.config.LogLevel > 0 {
			n.log.Println("[ERROR] Failed to start network:", err)
		}
		n.setLastStartError(err)
		return err
	}
	if err := n.SetThresSign(startConfig.PubKey, startConfig.KeyShare, startConfig.Session); err != nil {
		if n.config.LogLevel > 0 {
			n.log.Println("[ERROR] Failed to set threshold signature:", err)
		}
		n.setLastStartError(err)
		return err
	}
	if n.config.IsAngelfishConsensus() {
		if err := n.SetSupportSign(startConfig.SupportPubKey, startConfig.SupportKeyShare); err != nil {
			if n.config.LogLevel > 0 {
				n.log.Println("[ERROR] Failed to set Angelfish support aggregate signature:", err)
			}
			n.setLastStartError(err)
			return err
		}
	}
	if n.crashed {
		if n.config.LogLevel > 1 {
			n.log.Println("[INFO] Node is configured as start-time crashed; consensus and proposal runtime will remain silent")
		}
		return nil
	}
	go n.StartConsensus()

	return nil
}

func (n *Node) setLastStartError(err error) {
	n.statusLock.Lock()
	defer n.statusLock.Unlock()
	if err == nil {
		n.lastStartError = ""
		return
	}
	n.lastStartError = err.Error()
}

func (n *Node) Stop() {
	n.stopConsensusFetching()
	if n.p2pServer != nil {
		n.p2pServer.Stop()
	}
	if n.workerServer != nil {
		n.workerServer.Stop()
	}
	if n.proposalRuntime != nil {
		n.proposalRuntime.Stop()
	}
	if n.ctrlServer != nil {
		n.ctrlServer.Stop()
	}
	if n.mainStopCh != nil {
		close(n.mainStopCh)
	}
	n.mainStopCh = nil
	if n.config.LogLevel > 1 {
		n.log.Println("[INFO] Node stopped")
	}
}

func (n *Node) Close() {
	n.Stop()
	if n.database != nil {
		n.database.Close()
		n.database = nil
	}
	if n.config.LogLevel > 1 {
		n.log.Println("[INFO] Node closed")
	}
}
