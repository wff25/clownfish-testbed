package dag

import (
	"bytes"
	"errors"
	"log"
	"sync"

	"clownfish/src/consensus/recovery"
	"clownfish/src/utils/serialize"
	thressign "clownfish/src/utils/thresSign"
)

const (
	NOVOTE TYPE = iota
)

type NOVOTEMessage struct {
	From       int
	InstanceId string
	Type       TYPE
	Justify    *QCBase
	SignShare  thressign.SignShare
}

func NewNOVOTEMessage(from int, tmoId string, msgType TYPE, justify *QCBase, signShare thressign.SignShare) *NOVOTEMessage {
	return &NOVOTEMessage{
		From:       from,
		InstanceId: tmoId,
		Type:       msgType,
		Justify:    justify,
		SignShare:  signShare,
	}
}

func (m *NOVOTEMessage) GetBaseBytes() []byte {
	return stringToBytes(m.InstanceId)
}

type NOVOTEHandler struct {
	sync.RWMutex
	recovery    *recovery.Collector
	I           int
	N           int
	F           int
	InstanceId  string
	Leader      int
	Done        bool //QC received
	timeoutCert *QCBase

	thresSign *thressign.ThresSignContext

	doneChannel chan string

	logLevel int
	log      *log.Logger
}

func (m *NOVOTEHandler) GetBaseBytes() []byte {
	return stringToBytes(m.InstanceId)
}

func NewNOVOTEHandler(i int, n int, f int, insid string, thresSign *thressign.ThresSignContext, doneChannel chan string, logger *log.Logger, logLevel int) *NOVOTEHandler {
	return &NOVOTEHandler{
		recovery:    recovery.New(thresSign, n, f, insid, "novote"),
		I:           i,
		N:           n,
		F:           f,
		InstanceId:  insid,
		Done:        false,
		thresSign:   thresSign,
		doneChannel: doneChannel,
		timeoutCert: nil,
		logLevel:    logLevel,
		log:         logger,
	}
}

func (cbc *NOVOTEHandler) NOVOTEMessageToBroadcastSendList(msg *NOVOTEMessage) []*SendTuple {
	out := newBroadcastSendList(serialize.Serialize(*msg), cbc.N)
	return out
}

func (cbc *NOVOTEHandler) NOVOTEMessageToSendList(msg *NOVOTEMessage, to int) []*SendTuple {
	serMsg := serialize.Serialize(*msg)
	result := []*SendTuple{
		newSendTuple(to, serMsg),
	}
	return result
}

func (cbc *NOVOTEHandler) HandleNOVOTE(msg NOVOTEMessage) ([]*SendTuple, error) {
	if err := cbc.verifyMessage(&msg); err != nil {
		return nil, err
	}
	_, cert, err := cbc.recovery.Add(msg.From, msg.SignShare, false)
	if cert != nil {
		cbc.finishRecovery(NewQCBase(cbc.GetBaseBytes(), cert))
	}
	return nil, err
}

func (cbc *NOVOTEHandler) HandleTC_(qc *QCBase) {
	if qc == nil || !bytes.Equal(qc.BaseBytes, cbc.GetBaseBytes()) || cbc.thresSign.VerifyRecoveryAt(cbc.GetBaseBytes(), qc.QC, "received_certificate_handler", "") != nil {
		return
	}
	cbc.finishRecovery(qc)
}

// finishRecovery accepts only certificates authenticated by the collector or receiver.
func (cbc *NOVOTEHandler) finishRecovery(qc *QCBase) {
	cbc.recovery.Stop()
	cbc.Lock()
	if cbc.Done == false {
		cbc.Done = true
		cbc.timeoutCert = qc
		go cbc.BroadcastDone()
	}
	cbc.Unlock()
}

func (cbc *NOVOTEHandler) BroadcastDone() {
	cbc.doneChannel <- cbc.InstanceId
}

func (cbc *NOVOTEHandler) HandleMessage(msgBytes []byte) ([]*SendTuple, error) {
	var msg NOVOTEMessage
	if err := serialize.Deserialize(msgBytes, &msg); err != nil {
		return nil, err
	}

	return cbc.handleDecoded(msg)
}

func (cbc *NOVOTEHandler) handleDecoded(msg NOVOTEMessage) ([]*SendTuple, error) {
	if cbc.logLevel > 4 {
		cbc.log.Println("[DEBUG] [NOVOTE]", cbc.InstanceId, "receive", msg.Type, "from", msg.From)
	}

	var returnMsgMap []*SendTuple
	var err error
	switch msg.Type {
	case NOVOTE:
		returnMsgMap, err = cbc.HandleNOVOTE(msg)
	default:
		return nil, errors.New("unknown recovery message type")
	}
	if err != nil {
		return nil, err
	} else if returnMsgMap == nil {
		return nil, nil
	} else {
		return returnMsgMap, nil
	}
}

func (cbc *NOVOTEHandler) Propose() ([]byte, error) {
	signShare, err := cbc.thresSign.SignRecovery(cbc.GetBaseBytes())
	if err != nil {
		return nil, err
	}
	returnMsg := NewNOVOTEMessage(cbc.I, cbc.InstanceId, NOVOTE, nil, signShare)
	return serialize.Serialize(*returnMsg), nil
}

func (cbc *NOVOTEHandler) GetState() string {
	cbc.RLock()
	defer cbc.RUnlock()
	if cbc.Done {
		return "DONE"
	} else {
		return "NOT_DONE"
	}
}

func (cbc *NOVOTEHandler) GetNVC() *QCBase {
	cbc.RLock()
	defer cbc.RUnlock()
	if cbc.Done {
		return cbc.timeoutCert
	} else {
		return nil
	}
}

func (cbc *NOVOTEHandler) verifyMessage(msg *NOVOTEMessage) error {
	if msg.InstanceId != cbc.InstanceId || msg.From < 0 || msg.From >= cbc.N || (msg.Type != NOVOTE) {
		return errors.New("recovery instance/type/sender mismatch")
	}
	if msg.Type == NOVOTE && msg.SignShare == nil {
		return errors.New("missing recovery share")
	}
	if msg.Justify != nil {
		if !bytes.Equal(msg.Justify.BaseBytes, cbc.GetBaseBytes()) || cbc.thresSign.VerifyRecoveryAt(cbc.GetBaseBytes(), msg.Justify.QC, "received_certificate_validation", "") != nil {
			return errors.New("invalid recovery certificate/domain")
		}
	}
	return nil
}

// HandleMessageFrom binds the transport envelope to the inner recovery message.
func (cbc *NOVOTEHandler) HandleMessageFrom(data []byte, from int, instance string) ([]*SendTuple, error) {
	var msg NOVOTEMessage
	if err := serialize.Deserialize(data, &msg); err != nil {
		return nil, err
	}
	if msg.From != from || msg.InstanceId != instance || instance != cbc.InstanceId {
		return nil, errors.New("recovery envelope mismatch")
	}
	return cbc.handleDecoded(msg)
}

// Check recovery certificates on both proposals and fetches.
func (cbc *CBCHandler) validateRecoveryCertificates(node *NodeSailfish) (result error) {
	if node.TC == nil && node.NVC == nil {
		return nil
	}
	_, round, _, err := ExtractName(cbc.CBCId)
	if err != nil || round < 1 {
		return errors.New("invalid vertex round for recovery certificate")
	}
	check := func(qc *QCBase, expected string) error {
		if qc == nil {
			return nil
		}
		if cbc.thresSign == nil || !bytes.Equal(qc.BaseBytes, []byte(expected)) || cbc.thresSign.VerifyRecoveryAt([]byte(expected), qc.QC, "embedded_cbc", "") != nil {
			return errors.New("invalid embedded recovery certificate/domain")
		}
		return nil
	}
	if err := check(node.TC, GetTimeoutName(round-1)); err != nil {
		return err
	}
	return check(node.NVC, GetNovoteName(round-1))
}
