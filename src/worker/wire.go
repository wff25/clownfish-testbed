package worker

import (
	"clownfish/src/utils/hashTools"
	"clownfish/src/utils/serialize"
)

const (
	workerWireTypeBatch     = "batch"
	workerWireTypeFetchReq  = "fetch_req"
	workerWireTypeFetchResp = "fetch_resp"
)

type workerWireMessage struct {
	Type   string         `json:"type"`
	Batch  *Batch         `json:"batch,omitempty"`
	Digest hashTools.Hash `json:"digest,omitempty"`
}

type BatchAck struct {
	Digest hashTools.Hash `json:"digest"`
	FromID int            `json:"from_id"`
}

func newBatchWireMessage(batch *Batch) *workerWireMessage {
	return &workerWireMessage{
		Type:  workerWireTypeBatch,
		Batch: batch,
	}
}

func newFetchReqWireMessage(digest hashTools.Hash) *workerWireMessage {
	return &workerWireMessage{
		Type:   workerWireTypeFetchReq,
		Digest: append(hashTools.Hash(nil), digest...),
	}
}

func newFetchRespWireMessage(batch *Batch) *workerWireMessage {
	return &workerWireMessage{
		Type:  workerWireTypeFetchResp,
		Batch: batch,
	}
}

func parseWorkerWireMessage(data []byte) (*workerWireMessage, error) {
	return serialize.Parse[workerWireMessage](data)
}
