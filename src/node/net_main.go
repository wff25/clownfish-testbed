package node

import "clownfish/src/network/v2"

func (n *Node) main() {
	for {
		select {
		case msg := <-n.p2pCh:

			n.handleP2PMessage(msg)
		case msg := <-n.ctrlCh:
			n.handleCtrlMessage(msg)
		case msg := <-n.workerCh:

			n.handleWorkerMessage(msg)
		case <-n.mainStopCh:
			for {
				select {
				case msg := <-n.p2pCh:
					n.dropMessage(msg)
				case msg := <-n.ctrlCh:
					n.dropMessage(msg)
				case msg := <-n.workerCh:
					n.dropMessage(msg)
				default:
					return
				}
			}
		}
	}
}

func (n *Node) dropMessage(msg *network.Message) {
	if msg.ReplyCh != nil {
		msg.ReplyCh <- nil
	}
}
