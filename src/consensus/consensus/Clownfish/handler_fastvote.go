package dag

import (
	"bytes"
	"errors"
	"fmt"
	"sync"

	"clownfish/src/utils/serialize"
	thressign "clownfish/src/utils/thresSign"
)

const (
	FASTVOTE TYPE = iota
)

const FastVoteDomain = "clownfish/fastvote/v2"

type FASTVOTEMessage struct {
	From       int
	InstanceId string
	Type       TYPE
	FV         *FastVote
	SignShare  thressign.SignShare
}

func NewFASTVOTEMessage(from int, insid string, fv *FastVote) *FASTVOTEMessage {
	return &FASTVOTEMessage{From: from, InstanceId: insid, Type: FASTVOTE, FV: fv}
}

func (m *FASTVOTEMessage) signingBytes() []byte {
	if m.FV == nil {
		return nil
	}
	var buf bytes.Buffer
	writeStringWithLen(&buf, m.InstanceId)
	writeStringWithLen(&buf, fmt.Sprintf("%d/%d/%d", m.FV.Round, m.FV.Source, m.FV.Leader))
	return buf.Bytes()
}

type FASTVOTEHandler struct {
	sync.RWMutex
	I               int
	N               int
	InstanceId      string
	fv              *FastVote
	thresSign       *thressign.ThresSignContext
	leaderSelection string
	doneChannel     chan string
}

func NewFASTVOTEHandler(i, n int, insid string, done chan string, sign *thressign.ThresSignContext, mode string) *FASTVOTEHandler {
	return &FASTVOTEHandler{I: i, N: n, InstanceId: insid, doneChannel: done, thresSign: sign, leaderSelection: mode}
}

func (h *FASTVOTEHandler) HandleMessage(data []byte) ([]*SendTuple, error) {
	var msg FASTVOTEMessage
	if err := serialize.Deserialize(data, &msg); err != nil {
		return nil, err
	}
	return h.handleDecoded(msg, msg.From, msg.InstanceId)
}

// The target's CBC certificate binds the body hash.
func (h *FASTVOTEHandler) HandleMessageFrom(data []byte, from int, instance string) ([]*SendTuple, error) {
	var msg FASTVOTEMessage
	if err := serialize.Deserialize(data, &msg); err != nil {
		return nil, err
	}
	return h.handleDecoded(msg, from, instance)
}

func (h *FASTVOTEHandler) handleDecoded(msg FASTVOTEMessage, from int, instance string) ([]*SendTuple, error) {
	_, round, source, _ := ExtractName(h.InstanceId)
	if msg.Type != FASTVOTE || msg.FV == nil || round < 2 || source < 0 || source >= h.N || h.InstanceId != GetFASTVOTEName(round, source) || instance != h.InstanceId || msg.InstanceId != instance || msg.From != from || from != source || msg.FV.Source != source || msg.FV.Round != round || msg.FV.Leader != LeaderForView(round-1, h.N, h.leaderSelection) {
		return nil, errors.New("FastVote source/instance/round/target mismatch")
	}
	if h.thresSign == nil {
		return nil, errors.New("FastVote missing signing context")
	}
	validator, ok := h.thresSign.Method.(interface {
		ValidateCBCSigner(thressign.PublicKey, int, int, []byte) error
	})
	if !ok {
		return nil, errors.New("FastVote method lacks signer binding")
	}
	if err := validator.ValidateCBCSigner(h.thresSign.PubKey, source, h.N, msg.SignShare); err != nil {
		return nil, err
	}
	if err := h.thresSign.VerifyShareFor(FastVoteDomain, msg.signingBytes(), msg.SignShare); err != nil {
		return nil, err
	}
	h.Lock()
	if h.fv == nil {
		copyVote := *msg.FV
		h.fv = &copyVote
		go h.BroadcastDone()
	}
	h.Unlock()
	return nil, nil
}

func (h *FASTVOTEHandler) BroadcastDone() { h.doneChannel <- h.InstanceId }
func (h *FASTVOTEHandler) Propose(fv *FastVote) ([]byte, error) {
	if h.thresSign == nil || fv == nil || fv.Source != h.I || h.InstanceId != GetFASTVOTEName(fv.Round, h.I) || fv.Round < 2 || fv.Leader != LeaderForView(fv.Round-1, h.N, h.leaderSelection) {
		return nil, errors.New("invalid local FastVote")
	}
	msg := NewFASTVOTEMessage(h.I, h.InstanceId, fv)
	var err error
	msg.SignShare, err = h.thresSign.SignFor(FastVoteDomain, msg.signingBytes())
	if err != nil {
		return nil, err
	}
	return serialize.Serialize(*msg), nil
}

func (h *FASTVOTEHandler) GetFastVote() *FastVote {
	h.RLock()
	defer h.RUnlock()
	if h.fv == nil {
		return nil
	}
	fv := *h.fv
	return &fv
}

func (h *FASTVOTEHandler) GetState() string {
	h.RLock()
	defer h.RUnlock()
	if h.fv == nil {
		return ""
	}
	return string(serialize.Serialize(h.fv))
}
