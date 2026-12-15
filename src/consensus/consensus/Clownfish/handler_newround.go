package dag

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
	"strconv"

	thressign "clownfish/src/utils/thresSign"
)

const NewRoundDomain = "clownfish/newround/prev-round/v1"

// NewRoundMessage forwards prior-round QCs to the next leader.
type NewRoundMessage struct {
	N, Threshold                      int
	Source, TargetRound, TargetLeader int
	Certificates                      []*QC
	PreviousLeader                    *QC
	NVC                               *QCBase
	SignShare                         thressign.SignShare
}

type VerifiedNewRound struct {
	sign                      *thressign.ThresSignContext
	Message                   *NewRoundMessage
	TargetRound, TargetLeader int
	CertifiedRefs             []*NodeRef
	PreviousLeader            *NodeRef
	NVC                       *QCBase
	certificates              []*QC
}

func GetNewRoundName(targetRound, source int) string {
	return fmt.Sprintf("newround-%d-%d", targetRound, source)
}

type newRoundContext struct {
	epoch, committee string
	n, threshold     int
}

func getNewRoundContext(sign *thressign.ThresSignContext, n, f int) (newRoundContext, error) {
	if sign == nil || sign.Method == nil || sign.CBC == nil || n < 1 || f < 0 || f >= n {
		return newRoundContext{}, errors.New("NewRound: missing actual committee crypto context")
	}
	committee := sign.CBC.Committee()
	auth := sign.AuthContext()
	if committee.N != n || committee.Threshold != n-f || auth == nil || auth.N() != n || auth.Threshold() != n-f || committee.Session != auth.Session() {
		return newRoundContext{}, errors.New("NewRound: actual N/threshold/epoch/committee mismatch")
	}
	return newRoundContext{epoch: auth.Session(), committee: auth.Committee(), n: n, threshold: n - f}, nil
}

func (c newRoundContext) scope() string {
	return NewRoundDomain + "\x00" + c.epoch + "\x00" + c.committee + "\x00" + strconv.Itoa(c.n) + "/" + strconv.Itoa(c.threshold)
}

// BindNewRoundContext fixes the verifier before the first CBC certificate arrives.
func (s *VerifiedCertStore) BindNewRoundContext(sign *thressign.ThresSignContext, n, f int) error {
	if s == nil {
		return errors.New("NewRound: missing certificate store")
	}
	context, err := getNewRoundContext(sign, n, f)
	if err != nil {
		return err
	}
	if err := s.bindContext(sign); err != nil {
		return err
	}
	s.lock.Lock()
	defer s.lock.Unlock()
	if s.newRoundBoundScope != "" && s.newRoundBoundScope != context.scope() {
		return errors.New("NewRound: certificate store already belongs to another committee/epoch")
	}
	s.newRoundBoundScope = context.scope()
	return nil
}

func cloneNewRoundMessage(msg *NewRoundMessage) *NewRoundMessage {
	if msg == nil {
		return nil
	}
	copyMessage := *msg
	copyMessage.Certificates = make([]*QC, len(msg.Certificates))
	for i, qc := range msg.Certificates {
		copyMessage.Certificates[i] = cloneQC(qc)
	}
	copyMessage.PreviousLeader = cloneQC(msg.PreviousLeader)
	copyMessage.NVC = cloneQCBase(msg.NVC)
	copyMessage.SignShare = append(thressign.SignShare(nil), msg.SignShare...)
	return &copyMessage
}

// SigningBytes covers all proofs in canonical certificate order.
func (m *NewRoundMessage) SigningBytes() []byte {
	if m == nil {
		return nil
	}
	var out bytes.Buffer
	putInt := func(value int) { _ = binary.Write(&out, binary.BigEndian, int64(value)) }
	putBytes := func(value []byte) { putInt(len(value)); _, _ = out.Write(value) }
	putQC := func(qc *QC) {
		if qc == nil {
			putInt(0)
			return
		}
		putInt(1)
		putBytes([]byte(qc.NodeId))
		putBytes(qc.NodeHash)
		putBytes(qc.QC)
	}
	putInt(m.N)
	putInt(m.Threshold)
	putInt(m.Source)
	putInt(m.TargetRound)
	putInt(m.TargetLeader)
	certs := append([]*QC(nil), m.Certificates...)
	sort.Slice(certs, func(i, j int) bool {
		if certs[i] == nil {
			return certs[j] != nil
		}
		if certs[j] == nil {
			return false
		}
		if certs[i].NodeId != certs[j].NodeId {
			return certs[i].NodeId < certs[j].NodeId
		}
		if cmp := bytes.Compare(certs[i].NodeHash, certs[j].NodeHash); cmp != 0 {
			return cmp < 0
		}
		return bytes.Compare(certs[i].QC, certs[j].QC) < 0
	})
	putInt(len(certs))
	for _, qc := range certs {
		putQC(qc)
	}
	putQC(m.PreviousLeader)
	if m.NVC == nil {
		putInt(0)
	} else {
		putInt(1)
		putBytes(m.NVC.BaseBytes)
		putBytes(m.NVC.QC)
	}
	return out.Bytes()
}

func NewSignedNewRound(source, targetRound, n, f int, mode string, certs []*QC, previousLeader *QC, nvc *QCBase, sign *thressign.ThresSignContext) (*NewRoundMessage, error) {
	_, err := getNewRoundContext(sign, n, f)
	if err != nil {
		return nil, err
	}
	msg := cloneNewRoundMessage(&NewRoundMessage{N: n, Threshold: n - f, Source: source, TargetRound: targetRound, TargetLeader: LeaderForView(targetRound, n, mode), Certificates: certs, PreviousLeader: previousLeader, NVC: nvc})
	if err := validateNewRoundStructure(msg, n, f, mode); err != nil {
		return nil, err
	}
	msg.SignShare, err = sign.SignFor(NewRoundDomain, msg.SigningBytes())
	if err != nil {
		return nil, err
	}
	return msg, nil
}

func validateNewRoundStructure(msg *NewRoundMessage, n, f int, mode string) error {
	if msg == nil || msg.N != n || msg.Threshold != n-f || msg.Source < 0 || msg.Source >= n || msg.TargetRound <= 1 || msg.TargetLeader != LeaderForView(msg.TargetRound, n, mode) || len(msg.Certificates) != n-f {
		return errors.New("NewRound: invalid domain/source/target/quorum")
	}
	previousRound := msg.TargetRound - 1
	previousName := GetCBCName(previousRound, LeaderForView(previousRound, n, mode))
	seen := make(map[int]bool, n-f)
	var previousQC *QC
	for _, qc := range msg.Certificates {
		if qc == nil || len(qc.NodeHash) == 0 || len(qc.QC) == 0 {
			return errors.New("NewRound: missing certificate metadata")
		}
		kind, round, proposer, _ := ExtractName(qc.NodeId)
		if kind != "cbc" || round != previousRound || proposer < 0 || proposer >= n || qc.NodeId != GetCBCName(round, proposer) || seen[proposer] {
			return errors.New("NewRound: certificates require distinct canonical previous-round proposers")
		}
		seen[proposer] = true
		if qc.NodeId == previousName {
			previousQC = qc
		}
	}
	if (msg.PreviousLeader == nil) == (msg.NVC == nil) {
		return errors.New("NewRound: exactly one previous leader proof is required")
	}
	if msg.PreviousLeader != nil {
		qc := msg.PreviousLeader
		if previousQC == nil || qc.NodeId != previousName || !qc.NodeHash.Equal(previousQC.NodeHash) || !bytes.Equal(qc.QC, previousQC.QC) {
			return errors.New("NewRound: previous leader certificate must be in the quorum")
		}
	} else if !bytes.Equal(msg.NVC.BaseBytes, []byte(GetNovoteName(previousRound))) || len(msg.NVC.QC) == 0 {
		return errors.New("NewRound: invalid previous-round NVC metadata")
	}
	return nil
}

// ValidateNewRound verifies the certificates in a NewRound bundle.
func ValidateNewRound(msg *NewRoundMessage, from, receiver, n, f int, mode string, sign *thressign.ThresSignContext, store *VerifiedCertStore) (*VerifiedNewRound, error) {
	context, err := getNewRoundContext(sign, n, f)
	if err != nil {
		return nil, err
	}
	if store != nil {
		if err := store.BindNewRoundContext(sign, n, f); err != nil {
			return nil, err
		}
	}
	msg = cloneNewRoundMessage(msg)
	if err := validateNewRoundStructure(msg, n, f, mode); err != nil {
		return nil, err
	}
	if msg.Source != from || msg.TargetLeader != receiver {
		return nil, errors.New("NewRound: transport source/receiver mismatch")
	}
	validator, ok := sign.Method.(interface {
		ValidateCBCSigner(thressign.PublicKey, int, int, []byte) error
	})
	if !ok {
		return nil, errors.New("NewRound: signing method lacks source binding")
	}
	if err := validator.ValidateCBCSigner(sign.PubKey, from, n, msg.SignShare); err != nil {
		return nil, err
	}
	if err := sign.VerifyShareFor(NewRoundDomain, msg.SigningBytes(), msg.SignShare); err != nil {
		return nil, fmt.Errorf("NewRound: invalid source authentication: %w", err)
	}
	refs := make([]*NodeRef, 0, n-f)
	for _, qc := range msg.Certificates {
		if err := store.verifyNewRoundQC(context.scope(), qc, sign); err != nil {
			return nil, err
		}
		refs = append(refs, NewNodeRef(qc.NodeId, qc.NodeHash, qc))
	}
	if msg.NVC != nil && !validRecoveryQCAt(msg.NVC, GetNovoteName(msg.TargetRound-1), sign, "newround_previous_nvc", "") {
		return nil, errors.New("NewRound: invalid previous-round NVC signature")
	}
	sort.Slice(refs, func(i, j int) bool {
		_, _, a, _ := ExtractName(refs[i].NodeId)
		_, _, b, _ := ExtractName(refs[j].NodeId)
		return a < b
	})
	verified := &VerifiedNewRound{sign: sign, Message: msg, TargetRound: msg.TargetRound, TargetLeader: msg.TargetLeader, CertifiedRefs: refs, NVC: cloneQCBase(msg.NVC)}
	for _, qc := range msg.Certificates {
		verified.certificates = append(verified.certificates, cloneQC(qc))
	}
	if msg.PreviousLeader != nil {
		verified.PreviousLeader = NewNodeRef(msg.PreviousLeader.NodeId, msg.PreviousLeader.NodeHash, msg.PreviousLeader)
	}
	return verified, nil
}

// Install runs after bundle validation, outside graph and state locks.
func (v *VerifiedNewRound) Install(store *VerifiedCertStore) {
	if v == nil || store == nil {
		return
	}
	if err := store.bindContext(v.sign); err != nil {
		return
	}
	for _, qc := range v.certificates {
		store.PutVerifiedQC(qc)
		store.installReference(qc)
	}
}
