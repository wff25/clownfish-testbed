package dag

import (
	"bytes"
	"encoding/binary"
	"errors"
	"log"
	"strconv"
	"sync"

	"clownfish/src/consensus/recovery"
	"clownfish/src/utils/serialize"
	thressign "clownfish/src/utils/thresSign"
)

const (
	TO TYPE = iota
	TC
	TMOLastType
)

func intToBytes(num int) []byte {
	buf := make([]byte, 8)
	binary.BigEndian.PutUint64(buf, uint64(num))
	return buf
}

func intToBytesViaString(num int) []byte {
	str := strconv.Itoa(num)
	return []byte(str)
}

func stringToBytes(str string) []byte {
	return []byte(str)
}

type TMOMessage struct {
	From       int
	InstanceId string
	Type       TYPE
	Justify    *QCBase
	SignShare  thressign.SignShare
}

func NewTMOMessage(from int, tmoId string, msgType TYPE, justify *QCBase, signShare thressign.SignShare) *TMOMessage {
	return &TMOMessage{
		From:       from,
		InstanceId: tmoId,
		Type:       msgType,
		Justify:    justify,
		SignShare:  signShare,
	}
}

func (m *TMOMessage) GetBaseBytes() []byte {
	return stringToBytes(m.InstanceId)
}

type QCBase struct {
	BaseBytes []byte
	QC        thressign.Signature
}

func NewQCBase(b []byte, qc thressign.Signature) *QCBase {
	return &QCBase{
		BaseBytes: b,
		QC:        qc,
	}
}

type TMOHandler struct {
	sync.RWMutex
	recovery    *recovery.Collector
	I           int
	N           int
	F           int
	InstanceId  string
	Done        bool //QC received
	timeoutCert *QCBase

	thresSign *thressign.ThresSignContext

	doneChannel chan string

	logLevel int
	log      *log.Logger
}

func (m *TMOHandler) GetBaseBytes() []byte {
	return stringToBytes(m.InstanceId)
}

func NewTMOHandler(i int, n int, f int, insid string, thresSign *thressign.ThresSignContext, doneChannel chan string, logger *log.Logger, logLevel int) *TMOHandler {
	return &TMOHandler{
		recovery:    recovery.New(thresSign, n, f, insid, "timeout"),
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

func (cbc *TMOHandler) TMOMessageToBroadcastSendList(msg *TMOMessage) []*SendTuple {
	out := newBroadcastSendList(serialize.Serialize(*msg), cbc.N)
	return out
}

func (cbc *TMOHandler) TMOMessageToSendList(msg *TMOMessage, to int) []*SendTuple {
	serMsg := serialize.Serialize(*msg)
	result := []*SendTuple{
		newSendTuple(to, serMsg),
	}
	return result
}

func (cbc *TMOHandler) HandleTO(msg TMOMessage) ([]*SendTuple, error) {
	if msg.Type != TO {
		return nil, errors.New("expected Timeout share")
	}
	if err := cbc.verifyMessage(&msg); err != nil {
		return nil, err
	}
	forward, cert, err := cbc.recovery.Add(msg.From, msg.SignShare, true)
	var out []*SendTuple
	if forward {
		sig, e := cbc.thresSign.SignRecovery(cbc.GetBaseBytes())
		if e != nil {
			return nil, e
		}
		out = cbc.TMOMessageToBroadcastSendList(NewTMOMessage(cbc.I, cbc.InstanceId, TO, nil, sig))
	}
	if cert != nil {
		sends, e := cbc.finishRecovery(NewQCBase(cbc.GetBaseBytes(), cert), "collector")
		if e != nil {
			return out, e
		}
		out = append(out, sends...)
	}
	return out, err
}

func (cbc *TMOHandler) HandleTC_(qc *QCBase) ([]*SendTuple, error) {
	if qc == nil || !bytes.Equal(qc.BaseBytes, cbc.GetBaseBytes()) || cbc.thresSign.VerifyRecoveryAt(cbc.GetBaseBytes(), qc.QC, "received_certificate_handler", "") != nil {
		return nil, errors.New("invalid Timeout certificate/domain")
	}
	return cbc.finishRecovery(qc, "received_tc")
}

// finishRecovery accepts only certificates authenticated by the collector or receiver.
func (cbc *TMOHandler) finishRecovery(qc *QCBase, source ...string) ([]*SendTuple, error) {
	cbc.recovery.Stop()
	var returnMsgList []*SendTuple
	cbc.Lock()
	if cbc.Done == false {
		if cbc.logLevel > 3 {
			cbc.log.Println("[DEBUG] [TIMEOUT]", cbc.InstanceId, "time out done")
		}
		cbc.Done = true
		cbc.timeoutCert = qc
		go cbc.BroadcastDone()
		returnMsg := NewTMOMessage(cbc.I, cbc.InstanceId, TC, qc, nil)
		returnMsgList = cbc.TMOMessageToBroadcastSendList(returnMsg)
	}
	cbc.Unlock()

	return returnMsgList, nil
}

func (cbc *TMOHandler) BroadcastDone() {
	cbc.doneChannel <- cbc.InstanceId
}

func (cbc *TMOHandler) HandleTC(msg TMOMessage) ([]*SendTuple, error) {
	if msg.Type != TC {
		return nil, errors.New("expected TC")
	}
	if err := cbc.verifyMessage(&msg); err != nil {
		return nil, err
	}
	return cbc.finishRecovery(msg.Justify)
}

func (cbc *TMOHandler) HandleMessage(msgBytes []byte) ([]*SendTuple, error) {
	var msg TMOMessage
	if err := serialize.Deserialize(msgBytes, &msg); err != nil {
		return nil, err
	}

	return cbc.handleDecoded(msg)
}

func (cbc *TMOHandler) handleDecoded(msg TMOMessage) ([]*SendTuple, error) {
	if cbc.logLevel > 4 {
		cbc.log.Println("[DEBUG] [TIMEOUT]", cbc.InstanceId, "receive", msg.Type, "from", msg.From)
	}

	var returnMsgMap []*SendTuple
	var err error
	switch msg.Type {
	case TO:
		returnMsgMap, err = cbc.HandleTO(msg)
	case TC:
		returnMsgMap, err = cbc.HandleTC(msg)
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

func (cbc *TMOHandler) Propose() ([]byte, error) {
	signShare, err := cbc.thresSign.SignRecovery(cbc.GetBaseBytes())
	if err != nil {
		return nil, err
	}
	if !cbc.recovery.ClaimForward() {
		return nil, nil
	}
	returnMsg := NewTMOMessage(cbc.I, cbc.InstanceId, TO, nil, signShare)
	return serialize.Serialize(*returnMsg), nil
}

func (cbc *TMOHandler) GetState() string {
	cbc.RLock()
	defer cbc.RUnlock()
	if cbc.Done {
		return "DONE"
	} else {
		return "NOT_DONE"
	}
}

func (cbc *TMOHandler) GetTC() *QCBase {
	cbc.RLock()
	defer cbc.RUnlock()
	if cbc.Done {
		return cbc.timeoutCert
	} else {
		return nil
	}
}

func (cbc *TMOHandler) verifyMessage(msg *TMOMessage) error {
	if msg.InstanceId != cbc.InstanceId || msg.From < 0 || msg.From >= cbc.N || (msg.Type != TO && msg.Type != TC) {
		return errors.New("recovery instance/type/sender mismatch")
	}
	if msg.Type == TO && msg.SignShare == nil {
		return errors.New("missing recovery share")
	}
	if msg.Justify != nil {
		if !bytes.Equal(msg.Justify.BaseBytes, cbc.GetBaseBytes()) || cbc.thresSign.VerifyRecoveryAt(cbc.GetBaseBytes(), msg.Justify.QC, "received_certificate_validation", "") != nil {
			return errors.New("invalid recovery certificate/domain")
		}
	}
	if msg.Type == TC && (msg.Justify == nil || msg.SignShare != nil) {
		return errors.New("invalid TC structure")
	}
	return nil
}

// HandleMessageFrom binds the transport envelope to the inner recovery message.
func (cbc *TMOHandler) HandleMessageFrom(data []byte, from int, instance string) ([]*SendTuple, error) {
	var msg TMOMessage
	if err := serialize.Deserialize(data, &msg); err != nil {
		return nil, err
	}
	if msg.From != from || msg.InstanceId != instance || instance != cbc.InstanceId {
		return nil, errors.New("recovery envelope mismatch")
	}
	return cbc.handleDecoded(msg)
}
