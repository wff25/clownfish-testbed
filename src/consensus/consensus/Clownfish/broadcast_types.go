package dag

import (
	"clownfish/src/utils/hashTools"
	"clownfish/src/utils/serialize"
)

type MsgHandler interface {
	HandleMessage(msgBytes []byte) ([]*SendTuple, error)
	GetState() string
}

type BroadcastHandler interface {
	HandleMessage(msgBytes []byte) ([]*SendTuple, error)
	Propose(node HashNode) ([]byte, error)
	GetState() string
	GetNodeHash() hashTools.Hash
}

const CBCDomain = "Clownfish/CBC"

type NodeMessageBase struct {
	NodeId   string
	NodeHash hashTools.Hash
}

func newNodeMessageBase(nodeId string, nodeHash hashTools.Hash) *NodeMessageBase {
	return &NodeMessageBase{NodeId: nodeId, NodeHash: nodeHash}
}

func (mb *NodeMessageBase) MessageBaseBytes() []byte {
	return serialize.Serialize(*mb)
}

type SendTuple struct {
	To        int
	SendBytes []byte
}

func newSendTuple(to int, sendBytes []byte) *SendTuple {
	return &SendTuple{
		To:        to,
		SendBytes: sendBytes,
	}
}

func newBroadcastSendList(sendBytes []byte, n int) []*SendTuple {
	result := make([]*SendTuple, n)
	for i := 0; i < n; i++ {
		result[i] = &SendTuple{
			To:        i,
			SendBytes: sendBytes,
		}
	}
	return result
}
