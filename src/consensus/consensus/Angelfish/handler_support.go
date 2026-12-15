package dag

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"sort"
	"sync"

	"clownfish/src/utils/serialize"
	thressign "clownfish/src/utils/thresSign"
	"clownfish/src/utils/thresSign/aggregatebls"
)

const (
	SUPPORT TYPE = iota
	SUPPORT_VC
	SUPPORT_CVC
)

type SupportMessage struct {
	From             int
	InstanceId       string
	Type             TYPE
	Round            int
	Vote             bool
	ProposeNextRound bool
	VoteShare        thressign.SignShare
	CommitShare      thressign.SignShare
	Certificate      thressign.Signature
	Signers          []int
	SignShare        thressign.SignShare
}

func NewSupportMessage(from int, instanceID string, round int, vote bool, proposeNextRound bool, voteShare thressign.SignShare, commitShare thressign.SignShare) *SupportMessage {
	return &SupportMessage{
		From:             from,
		InstanceId:       instanceID,
		Type:             SUPPORT,
		Round:            round,
		Vote:             vote,
		ProposeNextRound: proposeNextRound,
		VoteShare:        voteShare,
		CommitShare:      commitShare,
	}
}

func NewSupportCertificateMessage(from int, instanceID string, round int, msgType TYPE, certificate thressign.Signature, signers []int) *SupportMessage {
	return &SupportMessage{
		From:        from,
		InstanceId:  instanceID,
		Type:        msgType,
		Round:       round,
		Certificate: certificate,
		Signers:     normalizedSigners(signers),
	}
}

func (m *SupportMessage) GetBaseBytes() []byte {
	buf := bytes.NewBuffer(make([]byte, 0, len(m.InstanceId)+24))
	writeBytesWithLen(buf, []byte(m.InstanceId))
	var tmp [8]byte
	binary.BigEndian.PutUint64(tmp[:], uint64(m.From))
	buf.Write(tmp[:])
	binary.BigEndian.PutUint64(tmp[:], uint64(m.Round))
	buf.Write(tmp[:])
	if m.Vote {
		buf.WriteByte(1)
	} else {
		buf.WriteByte(0)
	}
	if m.ProposeNextRound {
		buf.WriteByte(1)
	} else {
		buf.WriteByte(0)
	}
	return buf.Bytes()
}

func supportVCBaseBytes(round int) []byte {
	return []byte(fmt.Sprintf("support-vc-%d", round))
}

func supportCVCBaseBytes(round int) []byte {
	return []byte(fmt.Sprintf("support-cvc-%d", round))
}

func normalizedSigners(signers []int) []int {
	out := append([]int(nil), signers...)
	sort.Ints(out)
	return out
}

type SupportHandler struct {
	sync.RWMutex
	operation sync.Mutex // Acquire outside the graph and state locks.

	I          int
	N          int
	F          int
	InstanceId string
	Round      int
	messages   []*SupportMessage
	messageKey map[string]bool
	rawByFrom  map[int]*SupportMessage
	vcAuthors  map[int]bool
	cvcAuthors map[int]bool

	thresSign *thressign.ThresSignContext

	doneChannel chan string

	logLevel int
	log      *log.Logger
}

func NewSupportHandler(i int, n int, f int, insid string, thresSign *thressign.ThresSignContext, doneChannel chan string, logger *log.Logger, logLevel int) *SupportHandler {
	_, view, _, _ := ExtractName(insid)
	return &SupportHandler{
		I:          i,
		N:          n,
		F:          f,
		InstanceId: insid,
		Round:      view,
		messages:   make([]*SupportMessage, 0),
		messageKey: make(map[string]bool),
		rawByFrom:  make(map[int]*SupportMessage),
		vcAuthors:  make(map[int]bool),
		cvcAuthors: make(map[int]bool),
		thresSign:  thresSign,

		doneChannel: doneChannel,
		logLevel:    logLevel,
		log:         logger,
	}
}

func supportMessageKey(msg *SupportMessage) string {
	switch msg.Type {
	case SUPPORT:
		return fmt.Sprintf("support:%d", msg.From)
	case SUPPORT_VC, SUPPORT_CVC:
		return fmt.Sprintf("%d:%v", msg.Type, normalizedSigners(msg.Signers))
	default:
		return fmt.Sprintf("unknown:%d:%d:%v", msg.Type, msg.From, normalizedSigners(msg.Signers))
	}
}

func allSignersKnown(signers []int, known map[int]bool) bool {
	if len(signers) == 0 {
		return false
	}
	for _, signer := range signers {
		if !known[signer] {
			return false
		}
	}
	return true
}

func (h *SupportHandler) validateEnvelope(msg *SupportMessage) error {
	if msg.InstanceId != h.InstanceId {
		return errors.New("support: instance id mismatch")
	}
	if msg.Round != h.Round {
		return errors.New("support: round mismatch")
	}
	if msg.From < 0 || msg.From >= h.N {
		return errors.New("support: sender out of range")
	}
	switch msg.Type {
	case SUPPORT:
	case SUPPORT_VC, SUPPORT_CVC:
		if len(msg.Signers) == 0 {
			return errors.New("support: missing certificate signers")
		}
		for _, signer := range msg.Signers {
			if signer < 0 || signer >= h.N {
				return errors.New("support: certificate signer out of range")
			}
		}
	default:
		return errors.New("support: unknown message type")
	}
	return nil
}

func (h *SupportHandler) contributionAlreadyKnown(msg *SupportMessage) bool {
	h.RLock()
	defer h.RUnlock()
	switch msg.Type {
	case SUPPORT:
		_, ok := h.rawByFrom[msg.From]
		return ok
	case SUPPORT_VC:
		return allSignersKnown(msg.Signers, h.vcAuthors)
	case SUPPORT_CVC:
		return allSignersKnown(msg.Signers, h.cvcAuthors)
	default:
		return false
	}
}

func (h *SupportHandler) rememberContributionLocked(msg *SupportMessage) {
	switch msg.Type {
	case SUPPORT:
		h.vcAuthors[msg.From] = true
		if msg.Vote {
			h.cvcAuthors[msg.From] = true
		}
	case SUPPORT_VC:
		for _, signer := range msg.Signers {
			h.vcAuthors[signer] = true
		}
	case SUPPORT_CVC:
		for _, signer := range msg.Signers {
			h.cvcAuthors[signer] = true
		}
	}
}

func (h *SupportHandler) acceptSupport(msg SupportMessage) ([]*SendTuple, error) {
	first := false
	h.Lock()
	key := supportMessageKey(&msg)
	if !h.messageKey[key] {
		cp := *cloneSupport(&msg)
		cp.Signers = normalizedSigners(cp.Signers)
		h.messageKey[key] = true
		h.messages = append(h.messages, &cp)
		if cp.Type == SUPPORT {
			h.rawByFrom[cp.From] = &cp
		}
		h.rememberContributionLocked(&cp)
		first = true
		if h.logLevel > 4 {
			h.log.Println("[DEBUG] [SUPPORT]", h.InstanceId, "received", len(h.messages), "messages")
		}
	}
	h.Unlock()
	if first {
		go h.BroadcastDone()
	}
	return nil, nil
}

func (h *SupportHandler) BroadcastDone() {
	h.doneChannel <- h.InstanceId
}

func (h *SupportHandler) HandleMessage(msgBytes []byte) ([]*SendTuple, error) {
	var msg SupportMessage
	if err := serialize.Deserialize(msgBytes, &msg); err != nil {
		return nil, err
	}
	return h.HandleSupport(msg)
}

func (h *SupportHandler) Propose(vote bool, proposeNextRound bool) ([]byte, error) {
	if err := h.requireAggregateBLS(); err != nil {
		return nil, err
	}
	voteShare, err := h.thresSign.Sign(supportVCBaseBytes(h.Round))
	if err != nil {
		return nil, err
	}
	var commitShare thressign.SignShare
	if vote {
		commitShare, err = h.thresSign.Sign(supportCVCBaseBytes(h.Round))
		if err != nil {
			return nil, err
		}
	}
	msg := NewSupportMessage(h.I, h.InstanceId, h.Round, vote, proposeNextRound, voteShare, commitShare)
	return serialize.Serialize(*msg), nil
}

func (h *SupportHandler) GetSupportMessages() []*SupportMessage {
	h.RLock()
	defer h.RUnlock()
	result := make([]*SupportMessage, 0, len(h.messages))
	for _, msg := range h.messages {
		cp := *cloneSupport(msg)
		result = append(result, &cp)
	}
	return result
}

func (h *SupportHandler) GetRawSupportMessages() []*SupportMessage {
	h.RLock()
	defer h.RUnlock()
	result := make([]*SupportMessage, 0, len(h.rawByFrom))
	for _, msg := range h.rawByFrom {
		cp := *cloneSupport(msg)
		result = append(result, &cp)
	}
	return result
}

func (h *SupportHandler) GetState() string {
	h.RLock()
	defer h.RUnlock()
	if len(h.rawByFrom) >= h.N-h.F {
		return "DONE"
	}
	return "NOT_DONE"
}

func (h *SupportHandler) BuildVC() ([]byte, error) {
	shares := make([]thressign.SignShare, 0)
	h.RLock()
	for _, msg := range h.rawByFrom {
		if len(msg.VoteShare) > 0 {
			shares = append(shares, append(thressign.SignShare(nil), msg.VoteShare...))
		}
	}
	h.RUnlock()
	return h.buildCertificate(SUPPORT_VC, supportVCBaseBytes(h.Round), shares)
}

func (h *SupportHandler) CountVoteShares() int {
	h.RLock()
	defer h.RUnlock()
	count := 0
	for _, msg := range h.rawByFrom {
		if len(msg.VoteShare) > 0 {
			count++
		}
	}
	return count
}

func (h *SupportHandler) CountCommitShares() int {
	h.RLock()
	defer h.RUnlock()
	count := 0
	for _, msg := range h.rawByFrom {
		if msg.Vote && len(msg.CommitShare) > 0 {
			count++
		}
	}
	return count
}

func (h *SupportHandler) BuildCVC() ([]byte, error) {
	shares := make([]thressign.SignShare, 0)
	h.RLock()
	for _, msg := range h.rawByFrom {
		if msg.Vote && len(msg.CommitShare) > 0 {
			shares = append(shares, append(thressign.SignShare(nil), msg.CommitShare...))
		}
	}
	h.RUnlock()
	return h.buildCertificate(SUPPORT_CVC, supportCVCBaseBytes(h.Round), shares)
}

func (h *SupportHandler) buildCertificate(msgType TYPE, base []byte, shares []thressign.SignShare) ([]byte, error) {
	method, err := h.aggregateBLSMethod()
	if err != nil {
		return nil, err
	}
	cert, signers, err := method.CombineVerifiedMultiSignature(base, shares, h.thresSign.PubKey)
	if err != nil {
		return nil, err
	}
	msg := NewSupportCertificateMessage(h.I, h.InstanceId, h.Round, msgType, cert, signers)
	return serialize.Serialize(*msg), nil
}

func (h *SupportHandler) verifyMessage(msg *SupportMessage) error {
	if err := h.requireAggregateBLS(); err != nil {
		return err
	}
	switch msg.Type {
	case SUPPORT:
		return h.verifyRawSupport(msg)
	case SUPPORT_VC:
		return h.verifyCertificate(msg, supportVCBaseBytes(msg.Round))
	case SUPPORT_CVC:
		return h.verifyCertificate(msg, supportCVCBaseBytes(msg.Round))
	default:
		return errors.New("support: unknown message type")
	}
}

func (h *SupportHandler) verifyRawSupport(msg *SupportMessage) error {
	if len(msg.VoteShare) == 0 {
		return errors.New("support: missing vote signature share")
	}
	signer, err := aggregatebls.SignerFromShare(msg.VoteShare)
	if err != nil {
		return err
	}
	if signer != msg.From {
		return errors.New("support: vote share signer mismatch")
	}
	verifyErr := h.thresSign.VerifyShare(supportVCBaseBytes(msg.Round), msg.VoteShare)
	if verifyErr != nil {
		return errors.New("support: invalid vote signature share")
	}
	if !msg.Vote {
		return nil
	}
	if len(msg.CommitShare) == 0 {
		return errors.New("support: missing commit signature share")
	}
	signer, err = aggregatebls.SignerFromShare(msg.CommitShare)
	if err != nil {
		return err
	}
	if signer != msg.From {
		return errors.New("support: commit share signer mismatch")
	}
	verifyErr = h.thresSign.VerifyShare(supportCVCBaseBytes(msg.Round), msg.CommitShare)
	if verifyErr != nil {
		return errors.New("support: invalid commit signature share")
	}
	return nil
}

func (h *SupportHandler) verifyCertificate(msg *SupportMessage, base []byte) error {
	if len(msg.Certificate) == 0 {
		return errors.New("support: missing certificate")
	}
	method, err := h.aggregateBLSMethod()
	if err != nil {
		return err
	}
	if err := method.VerifyMultiSignature(base, msg.Certificate, h.thresSign.PubKey, msg.Signers); err != nil {
		return errors.New("support: invalid certificate")
	}
	return nil
}

func (h *SupportHandler) requireAggregateBLS() error {
	_, err := h.aggregateBLSMethod()
	return err
}

func (h *SupportHandler) aggregateBLSMethod() (*aggregatebls.AggregateBLS, error) {
	if h.thresSign == nil || h.thresSign.Method == nil {
		return nil, errors.New("support: missing threshold signer")
	}
	method, ok := h.thresSign.Method.(*aggregatebls.AggregateBLS)
	if !ok {
		return nil, errors.New("support: Angelfish VC/CVC requires aggregate_bls")
	}
	return method, nil
}
