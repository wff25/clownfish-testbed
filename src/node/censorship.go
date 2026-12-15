package node

import (
	"clownfish/src/byzantine"
	clownfish "clownfish/src/consensus/consensus/Clownfish"
	sailfish "clownfish/src/consensus/consensus/Sailfish"
)

// Apply censorship only to primary traffic, using the actual sender and recipient.
func (n *Node) configureApplicationCensorship(id int) {
	config := n.config.Censorship.Clone()
	if n.networkBase != nil {
		n.networkBase.censorship = config
	}
	if n.workerServer != nil {
		// Also remove any previously installed application policy on reconfiguration.
		n.workerServer.SetApplicationPolicy(nil)
	}
	if n.p2pServer == nil {
		return
	}
	n.p2pServer.SetApplicationPolicy(func(from, to, messageType int, payload []byte, reply bool) bool {
		if !config.Block(from, to) {
			return true
		}
		return config.AllowPrimaryMessage(from, to, n.primaryMessageKind(messageType, payload, reply))
	})
}

func (n *Node) primaryMessageKind(messageType int, payload []byte, reply bool) byzantine.PrimaryMessageKind {
	// Fetch RPC replies remain blocked even if their bytes contain a proposal.
	if reply || messageType != P2P_WRITE {
		return byzantine.PrimaryMessageOther
	}
	switch n.config.Consensus {
	case "sailfish":
		return sailfish.ClassifyPrimaryMessage(payload)
	case "clownfish", "clownfish_tc", "clownfish_balance":
		return clownfish.ClassifyPrimaryMessage(payload)
	default:
		return byzantine.PrimaryMessageOther
	}
}
