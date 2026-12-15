package node

import "clownfish/src/network/v2"

const (
	P2P_WRITE = iota
	P2P_WRITE_WITH_REPLY
)

func getP2PMessageTypeName(type_ int) string {
	switch type_ {
	case P2P_WRITE:
		return "P2P_WRITE"
	case P2P_WRITE_WITH_REPLY:
		return "P2P_WRITE_WITH_REPLY"
	default:
		return "UNKNOWN"
	}
}

func (n *Node) handleP2PMessage(msg *network.Message) {
	if n.config.LogLevel > 4 {
		n.log.Println("[DEBUG] Received P2P message from node", msg.From, "of type", getP2PMessageTypeName(msg.Type))
	}
	if n.crashed {
		switch msg.Type {
		case P2P_WRITE:
			return
		case P2P_WRITE_WITH_REPLY:
			return
		default:
			return
		}
	}
	switch msg.Type {
	case P2P_WRITE:
		go n.handleP2PWrite(msg)
	case P2P_WRITE_WITH_REPLY:
		go n.handleP2PWriteWithReply(msg)

	default:
		if n.config.LogLevel > 0 {
			n.log.Println("Unknown P2P message type:", msg.Type)
		}
		n.dropMessage(msg)
	}
}

func (n *Node) handleP2PWrite(msg *network.Message) {
	from := n.p2pServer.GetIDfromName(msg.From)
	if from < 0 || from >= n.networkBase.N() {
		if n.config.LogLevel > 0 {
			n.log.Println("[ERROR] Invalid sender ID in P2P_WRITE_TO_CONSENSUS message:", from)
		}
		return
	}
	n.networkBase.addMessage(msg.Payload, from)
}

func (n *Node) handleP2PWriteWithReply(msg *network.Message) {
	from := n.p2pServer.GetIDfromName(msg.From)
	if from < 0 || from >= n.networkBase.N() {
		if n.config.LogLevel > 0 {
			n.log.Println("[ERROR] Invalid sender ID in P2P_WRITE_TO_CONSENSUS message:", from)
		}
		return
	}
	n.networkBase.addReplyMessage(msg.Payload, from, msg.ReplyCh)
}
