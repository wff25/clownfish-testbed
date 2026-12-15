package dag

import (
	"errors"
	"log"
	"sync"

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
	I           int
	N           int
	F           int
	InstanceId  string
	Leader      int
	Done        bool //QC received
	messages    map[TYPE]map[int]*NOVOTEMessage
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
	msgs := make(map[TYPE]map[int]*NOVOTEMessage)
	for i := 0; i < int(1); i++ {
		if _, ok := msgs[TYPE(i)]; !ok {
			msgs[TYPE(i)] = make(map[int]*NOVOTEMessage)
		}
	}

	return &NOVOTEHandler{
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

func (cbc *NOVOTEHandler) generateQC(msgs map[int]*NOVOTEMessage, threshold int) (*QCBase, bool) {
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
	sign, err := cbc.thresSign.Combine(nmb, signShares)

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

func (cbc *NOVOTEHandler) NOVOTEMessageToBroadcastSendList(msg *NOVOTEMessage) []*SendTuple {
	return newBroadcastSendList(serialize.Serialize(*msg), cbc.N)
}

func (cbc *NOVOTEHandler) NOVOTEMessageToSendList(msg *NOVOTEMessage, to int) []*SendTuple {
	serMsg := serialize.Serialize(*msg)
	result := []*SendTuple{
		newSendTuple(to, serMsg),
	}
	return result
}

func (cbc *NOVOTEHandler) HandleNOVOTE(msg NOVOTEMessage) ([]*SendTuple, error) {
	flag2 := false
	cbc.Lock()
	if _, ok := cbc.messages[msg.Type]; !ok {
		cbc.messages[msg.Type] = make(map[int]*NOVOTEMessage)
	}
	if _, ok := cbc.messages[msg.Type][msg.From]; !ok {
		cbc.messages[msg.Type][msg.From] = &msg
		if cbc.logLevel > 4 {
			cbc.log.Println("[DEBUG] [NOVOTE]", cbc.InstanceId, " HandleNOVOTE receive ", len(cbc.messages[msg.Type]), "type", msg.Type, " messages ")
		}
		if len(cbc.messages[msg.Type]) == cbc.N-cbc.F {
			flag2 = true
			if cbc.logLevel > 4 {
				cbc.log.Println("[DEBUG] [NOVOTE]", cbc.InstanceId, " HandleNOVOTE threshold reach ")
			}
		}
	}
	cbc.Unlock()

	if flag2 == true {
		qc, ok := cbc.generateQC(cbc.messages[msg.Type], cbc.N-cbc.F)
		if ok {
			cbc.HandleTC_(qc)
		}
	}

	return nil, nil
}

func (cbc *NOVOTEHandler) HandleTC_(qc *QCBase) {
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
	if err := cbc.verifyMessage(&msg); err != nil {
		cbc.log.Println("Message from", msg.From, "failed to verify:", err)
		return nil, err
	}

	if cbc.logLevel > 4 {
		cbc.log.Println("[DEBUG] [NOVOTE]", cbc.InstanceId, "receive valid", msg.Type, "from", msg.From)
	}

	var returnMsgMap []*SendTuple
	var err error
	switch msg.Type {
	case NOVOTE:
		returnMsgMap, err = cbc.HandleNOVOTE(msg)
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

func (cbc *NOVOTEHandler) Propose() ([]byte, error) {
	signShare, _ := cbc.thresSign.Sign(cbc.GetBaseBytes())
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
	if msg.SignShare != nil {
		if cbc.thresSign.VerifyShare(msg.GetBaseBytes(), msg.SignShare) != nil {
			return errors.New("sign: invalid signature share")
		}
	}
	if msg.Justify != nil {
		if cbc.thresSign.Verify(msg.GetBaseBytes(), msg.Justify.QC) != nil {
			return errors.New("qc: invalid signature")
		} else {
			if cbc.logLevel > 4 {
				cbc.log.Println("[DEBUG] [NOVOTE]", cbc.InstanceId, "valid QC in message from", msg.From)
			}
		}
	}
	switch msg.Type {
	case NOVOTE:
		if msg.SignShare == nil {
			return errors.New("sign: missing signature share")
		}
	}
	return nil
}
