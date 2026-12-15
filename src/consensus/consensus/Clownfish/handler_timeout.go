package dag

import (
	"clownfish/src/utils/serialize"
	thressign "clownfish/src/utils/thresSign"
	"encoding/binary"
	"errors"
	"log"
	"strconv"
	"sync"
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
	I           int
	N           int
	F           int
	InstanceId  string
	Done        bool //QC received
	messages    map[TYPE]map[int]*TMOMessage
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
	msgs := make(map[TYPE]map[int]*TMOMessage)
	for i := 0; i < int(TMOLastType); i++ {
		if _, ok := msgs[TYPE(i)]; !ok {
			msgs[TYPE(i)] = make(map[int]*TMOMessage)
		}
	}

	return &TMOHandler{
		I:           i,
		N:           n,
		F:           f,
		InstanceId:  insid,
		Done:        false,
		messages:    msgs,
		thresSign:   thresSign,
		doneChannel: doneChannel,
		timeoutCert: nil,
		logLevel:    logLevel,
		log:         logger,
	}
}

func (cbc *TMOHandler) generateQC(msgs map[int]*TMOMessage, threshold int) (*QCBase, bool) {
	if len(msgs) < threshold {
		return nil, false
	}
	signShares := make([]thressign.SignShare, 0)
	for _, msg := range msgs {
		signShares = append(signShares, msg.SignShare)
		if msg.SignShare == nil {
			cbc.log.Println("Message from", msg.From, "has nil sign share")
		}
	}
	var nmb []byte
	for _, msg := range msgs {
		nmb = msg.GetBaseBytes()
		break
	}
	sign, err := cbc.thresSign.CombineRecovery(nmb, signShares)

	if err != nil {
		if cbc.logLevel > 0 {
			cbc.log.Println("[ERROR] failed to combine sign shares:", err)
		}
		return nil, false
	}
	return &QCBase{
		BaseBytes: nmb,
		QC:        sign,
	}, true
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
	flag1 := false
	flag2 := false
	cbc.Lock()
	if _, ok := cbc.messages[msg.Type]; !ok {
		cbc.messages[msg.Type] = make(map[int]*TMOMessage)
	}
	if _, ok := cbc.messages[msg.Type][msg.From]; !ok {
		cbc.messages[msg.Type][msg.From] = &msg
		if cbc.logLevel > 4 {
			cbc.log.Println("[DEBUG] [TIMEOUT]", cbc.InstanceId, " HandleTO receive ", len(cbc.messages[msg.Type]), "type", msg.Type, " messages ")
		}
		if len(cbc.messages[msg.Type]) == cbc.F+1 {
			flag1 = true
			if cbc.logLevel > 4 {
				cbc.log.Println("[DEBUG] [TIMEOUT]", cbc.InstanceId, " HandleTO threshold reach ")
			}
		}
		if len(cbc.messages[msg.Type]) == cbc.N-cbc.F {
			flag2 = true
			if cbc.logLevel > 4 {
				cbc.log.Println("[DEBUG] [TIMEOUT]", cbc.InstanceId, " HandleTO threshold reach ")
			}
		}
	}
	cbc.Unlock()

	if flag1 == true {
		signShare, _ := cbc.thresSign.SignRecovery(msg.GetBaseBytes())
		returnMsg := NewTMOMessage(cbc.I, cbc.InstanceId, TO, nil, signShare)
		returnMsgList := cbc.TMOMessageToBroadcastSendList(returnMsg)

		return returnMsgList, nil
	}
	if flag2 == true {
		qc, ok := cbc.generateQC(cbc.messages[msg.Type], cbc.N-cbc.F)
		if ok {
			returnMsgList, err := cbc.HandleTC_(qc)
			return returnMsgList, err
		}
	}

	return nil, nil
}

func (cbc *TMOHandler) HandleTC_(qc *QCBase) ([]*SendTuple, error) {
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
	recvFirstTime := false
	cbc.Lock()
	if _, ok := cbc.messages[msg.Type]; !ok {
		cbc.messages[msg.Type] = make(map[int]*TMOMessage)
	}
	if _, ok := cbc.messages[msg.Type][msg.From]; !ok {
		cbc.messages[msg.Type][msg.From] = &msg
		recvFirstTime = true
	}
	cbc.Unlock()
	if recvFirstTime == true {
		returnMsgList, err := cbc.HandleTC_(msg.Justify)
		return returnMsgList, err
	}

	return nil, nil
}

func (cbc *TMOHandler) HandleMessage(msgBytes []byte) ([]*SendTuple, error) {
	var msg TMOMessage
	if err := serialize.Deserialize(msgBytes, &msg); err != nil {
		return nil, err
	}
	if err := cbc.verifyMessage(&msg); err != nil {
		cbc.log.Println("Message from", msg.From, "failed to verify:", err)
		return nil, err
	}

	if cbc.logLevel > 4 {
		cbc.log.Println("[DEBUG] [TIMEOUT]", cbc.InstanceId, "receive valid", msg.Type, "from", msg.From)
	}

	var returnMsgMap []*SendTuple
	var err error
	switch msg.Type {
	case TO:
		returnMsgMap, err = cbc.HandleTO(msg)
	case TC:
		returnMsgMap, err = cbc.HandleTC(msg)
	default:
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
	signShare, _ := cbc.thresSign.SignRecovery(cbc.GetBaseBytes())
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
	if msg.SignShare != nil {
		if cbc.thresSign.VerifyRecoveryShare(msg.GetBaseBytes(), msg.SignShare) != nil {
			return errors.New("sign: invalid signature share")
		}
	}
	if msg.Justify != nil {
		if cbc.thresSign.VerifyRecoveryAt(msg.GetBaseBytes(), msg.Justify.QC, "received_certificate_validation", "") != nil {
			return errors.New("qc: invalid signature")
		} else {
			if cbc.logLevel > 4 {
				cbc.log.Println("[DEBUG] [CBC]", cbc.InstanceId, "valid QC in message from", msg.From)
			}
		}
	}
	switch msg.Type {
	case TO:
		if msg.SignShare == nil {
			return errors.New("sign: missing signature share")
		}
	case TC:
		if msg.Justify == nil {
			return errors.New("qc: missing justification")
		}
	}
	return nil
}
