package dag

import (
	"sync"

	"clownfish/src/utils/serialize"
)

const (
	FASTVOTE TYPE = iota
)

type FASTVOTEMessage struct {
	From       int
	InstanceId string
	Type       TYPE
	FV         *FastVote
}

func NewFASTVOTEMessage(from int, insid string, fv *FastVote) *FASTVOTEMessage {
	return &FASTVOTEMessage{
		From:       from,
		InstanceId: insid,
		Type:       FASTVOTE,
		FV:         fv,
	}
}

type FASTVOTEHandler struct {
	sync.RWMutex

	I int
	N int

	InstanceId string

	fv *FastVote

	doneChannel chan string
}

func NewFASTVOTEHandler(
	i int,
	n int,
	insid string,
	doneChannel chan string,
) *FASTVOTEHandler {

	return &FASTVOTEHandler{
		I:           i,
		N:           n,
		InstanceId:  insid,
		doneChannel: doneChannel,
	}
}

func (h *FASTVOTEHandler) HandleMessage(msgBytes []byte) ([]*SendTuple, error) {
	var msg FASTVOTEMessage
	err := serialize.Deserialize(msgBytes, &msg)
	if err != nil {
		return nil, err
	}

	h.Lock()

	if h.fv == nil {
		h.fv = msg.FV
		go h.BroadcastDone()
	}

	h.Unlock()

	return nil, nil
}

func (h *FASTVOTEHandler) BroadcastDone() {
	h.doneChannel <- h.InstanceId
}

func (h *FASTVOTEHandler) Propose(fv *FastVote) ([]byte, error) {
	msg := NewFASTVOTEMessage(
		h.I,
		h.InstanceId,
		fv,
	)

	return serialize.Serialize(*msg), nil
}

func (h *FASTVOTEHandler) GetFastVote() *FastVote {
	h.RLock()
	defer h.RUnlock()

	return h.fv
}

func (h *FASTVOTEHandler) GetState() string {
	h.RLock()
	defer h.RUnlock()

	if h.fv == nil {
		return ""
	}

	data := serialize.Serialize(h.fv)
	return string(data)
}
