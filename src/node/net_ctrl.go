package node

import (
	"os"
	"time"

	"clownfish/src/network/v2"
	"clownfish/src/utils/serialize"
)

const (
	CTRL_STOP = iota

	CTRL_GET_TIME
	// output: int64 (timestamp in nanoseconds)

	CTRL_SET_CONFIG_AND_START
	// input: NodeConfig + NetworkConfig (serialized as []byte)

	CTRL_SET_START_TIME
	// input: int64 (timestamp in nanoseconds)

	CTRL_START_CONSENSUS

	CTRL_GET_DATA_COLLECT
	// output: *CtrlDataCollect

	CTRL_GET_PROPOSAL_OUTPUT
	// output: *ProposalOutput

	_ // Reserved control message ID.

	CTRL_GET_NODE_STATUS
	// output: CtrlNodeStatus

	CTRL_GET_DIRECT_PAYLOAD
)

type CtrlNodeStatus struct {
	WorkloadMode         string `json:"workload_mode"`
	StartRequested       bool   `json:"start_requested"`
	Crashed              bool   `json:"crashed"`
	P2PServerReady       bool   `json:"p2p_server_ready"`
	WorkerServerReady    bool   `json:"worker_server_ready"`
	WorkerServerRequired bool   `json:"worker_server_required"`
	ProposalRuntimeReady bool   `json:"proposal_runtime_ready"`
	LastStartError       string `json:"last_start_error,omitempty"`
}

func getCtrlMessageTypeName(type_ int) string {
	switch type_ {
	case CTRL_STOP:
		return "CTRL_STOP"
	case CTRL_GET_TIME:
		return "CTRL_GET_TIME"
	case CTRL_SET_CONFIG_AND_START:
		return "CTRL_SET_CONFIG_AND_START"
	case CTRL_SET_START_TIME:
		return "CTRL_SET_START_TIME"
	case CTRL_START_CONSENSUS:
		return "CTRL_START_CONSENSUS"
	case CTRL_GET_DATA_COLLECT:
		return "CTRL_GET_DATA_COLLECT"
	case CTRL_GET_PROPOSAL_OUTPUT:
		return "CTRL_GET_PROPOSAL_OUTPUT"
	case CTRL_GET_NODE_STATUS:
		return "CTRL_GET_NODE_STATUS"
	case CTRL_GET_DIRECT_PAYLOAD:
		return "CTRL_GET_DIRECT_PAYLOAD"
	default:
		return "UNKNOWN"
	}
}

func (n *Node) handleCtrlMessage(msg *network.Message) {
	if n.config.LogLevel > 2 {
		n.log.Println("[INFO] Received control message from", msg.From, "of type", getCtrlMessageTypeName(msg.Type))
	}
	switch msg.Type {
	case CTRL_GET_DIRECT_PAYLOAD:
		go func() { msg.ReplyCh <- serialize.Serialize(n.payloadOutput()) }()
	case CTRL_STOP:
		go n.Stop()

	case CTRL_GET_TIME:
		currentTs := time.Now().UnixNano()
		msg.ReplyCh <- serialize.Serialize(currentTs)

	case CTRL_SET_CONFIG_AND_START:
		go n.handleCtrlSetConfigAndStart(msg)

	case CTRL_SET_START_TIME:
		var ts int64
		if err := serialize.Deserialize(msg.Payload, &ts); err != nil {
			n.log.Println("[ERROR] Failed to deserialize start time from control message:", err)
			n.dropMessage(msg)
			return
		}
		n.SetStartTime(ts)

	case CTRL_START_CONSENSUS:
		go n.StartConsensus()

	case CTRL_GET_DATA_COLLECT:
		go n.handleCtrlGetDataCollect(msg)

	case CTRL_GET_PROPOSAL_OUTPUT:
		go n.handleCtrlGetProposalOutput(msg)

	case CTRL_GET_NODE_STATUS:
		go n.handleCtrlGetNodeStatus(msg)

	default:
		if n.config.LogLevel > 0 {
			n.log.Println("[ERROR] Unknown control message type:", msg.Type)
		}
		n.dropMessage(msg)
	}
}

func (n *Node) handleCtrlGetNodeStatus(msg *network.Message) {
	n.statusLock.Lock()
	startRequested := n.startRequested
	lastStartError := n.lastStartError
	n.statusLock.Unlock()

	status := CtrlNodeStatus{
		StartRequested:       startRequested,
		Crashed:              n.crashed,
		WorkloadMode:         n.config.WorkloadMode,
		P2PServerReady:       n.p2pServer != nil,
		WorkerServerReady:    n.workerServer != nil,
		WorkerServerRequired: !n.config.DirectPayload(),
		ProposalRuntimeReady: n.proposalRuntime != nil,
		LastStartError:       lastStartError,
	}
	msg.ReplyCh <- serialize.Serialize(status)
}

func (n *Node) handleCtrlSetConfigAndStart(msg *network.Message) {
	startConfig, err := serialize.ParseJson[StartConfig](msg.Payload)
	if err != nil {
		n.log.Println("[ERROR] Failed to parse start config from control message:", err)
		msg.ReplyCh <- []byte(err.Error())
		return
	}
	err = n.Start(*startConfig)
	if err != nil {
		n.log.Println("[ERROR] Failed to start node from control message:", err)
		msg.ReplyCh <- []byte(err.Error())
	} else {
		msg.ReplyCh <- nil
	}
}

func (n *Node) handleCtrlGetDataCollect(msg *network.Message) {
	type CtrlDataCollect struct {
		RecoverySnapshotUnixNS                int64   `json:"recovery_snapshot_unix_ns,omitempty"`
		AverageTrafficServerReceived          float64 `json:"average_traffic_server_received"`
		AverageTrafficServerSent              float64 `json:"average_traffic_server_sent"`
		AverageTrafficServerSentGetBlock      float64 `json:"average_traffic_server_sent_get_block"`
		AverageTrafficServerSentGetCodedBlock float64 `json:"average_traffic_server_sent_get_coded_block"`

		AverageTrafficClientSent                  float64 `json:"average_traffic_client_sent"`
		AverageTrafficClientReceived              float64 `json:"average_traffic_client_received"`
		AverageTrafficClientReceivedGetBlock      float64 `json:"average_traffic_client_received_get_block"`
		AverageTrafficClientReceivedGetCodedBlock float64 `json:"average_traffic_client_received_get_coded_block"`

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
	dc := n.p2pServer.GetDataCollect()
	timeSeconds := time.Since(dc.StartTime).Seconds()
	if timeSeconds <= 0 {
		timeSeconds = 1
	}
	averageServerReceiveTraffic := float64(dc.TrafficServerReceived) / timeSeconds
	averageServerSendTraffic := float64(dc.TrafficServerSent) / timeSeconds
	averageClientReceiveTraffic := float64(dc.TrafficClientReceived) / timeSeconds
	averageClientSendTraffic := float64(dc.TrafficClientSent) / timeSeconds
	workerAverageServerReceiveTraffic := 0.0
	workerAverageServerSendTraffic := 0.0
	workerAverageClientReceiveTraffic := 0.0
	workerAverageClientSendTraffic := 0.0
	if n.workerServer != nil {
		workerDC := n.workerServer.GetDataCollect()
		workerTimeSeconds := time.Since(workerDC.StartTime).Seconds()
		if workerTimeSeconds <= 0 {
			workerTimeSeconds = 1
		}
		workerAverageServerReceiveTraffic = float64(workerDC.TrafficServerReceived) / workerTimeSeconds
		workerAverageServerSendTraffic = float64(workerDC.TrafficServerSent) / workerTimeSeconds
		workerAverageClientReceiveTraffic = float64(workerDC.TrafficClientReceived) / workerTimeSeconds
		workerAverageClientSendTraffic = float64(workerDC.TrafficClientSent) / workerTimeSeconds
	}
	status, err := os.Stat(n.config.DBFile)
	if err != nil {
		n.log.Println("[ERROR] Failed to get chain file size:", err)
		msg.ReplyCh <- nil
		return
	}
	dataCollect := CtrlDataCollect{
		RecoverySnapshotUnixNS:             time.Now().UnixNano(),
		AverageTrafficServerReceived:       averageServerReceiveTraffic,
		AverageTrafficServerSent:           averageServerSendTraffic,
		AverageTrafficClientSent:           averageClientSendTraffic,
		AverageTrafficClientReceived:       averageClientReceiveTraffic,
		AverageP2PTrafficServerReceived:    averageServerReceiveTraffic,
		AverageP2PTrafficServerSent:        averageServerSendTraffic,
		AverageP2PTrafficClientSent:        averageClientSendTraffic,
		AverageP2PTrafficClientReceived:    averageClientReceiveTraffic,
		AverageWorkerTrafficServerReceived: workerAverageServerReceiveTraffic,
		AverageWorkerTrafficServerSent:     workerAverageServerSendTraffic,
		AverageWorkerTrafficClientSent:     workerAverageClientSendTraffic,
		AverageWorkerTrafficClientReceived: workerAverageClientReceiveTraffic,
		ChainSize:                          status.Size(),
	}
	msg.ReplyCh <- serialize.Serialize(dataCollect)
}

func (n *Node) handleCtrlGetProposalOutput(msg *network.Message) {
	if n.proposalRuntime == nil {
		msg.ReplyCh <- nil
		return
	}
	select {
	case output := <-n.proposalRuntime.OutputChan():
		msg.ReplyCh <- serialize.Serialize(output)
	default:
		msg.ReplyCh <- nil
	}
}
