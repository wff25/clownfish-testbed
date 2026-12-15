package dag

import (
	"bytes"
	"clownfish/src/utils/hashTools"
	thressign "clownfish/src/utils/thresSign"
	"sync"
)

type VerifiedCertStore struct {
	lock          sync.RWMutex
	verified      map[certStoreKey]struct{}
	byInstance    map[string]certStoreKey
	bodyPresent   map[certStoreKey]bool
	committee     int
	byRound       map[int]map[int]*QC
	verifier      *thressign.ThresSignContext
	method        thressign.ThresSignMethod
	publicKey     thressign.PublicKey
	crypto        thressign.CBCCrypto
	auth          *thressign.AuthContext
	epoch         string
	qcs           map[certStoreKey]*QC
	referenceSink func(*QC)
	bodySink      func(string)
}

type certStoreKey struct {
	nodeID   string
	nodeHash string
}

func NewVerifiedCertStore() *VerifiedCertStore {
	return &VerifiedCertStore{
		verified:   make(map[certStoreKey]struct{}),
		qcs:        make(map[certStoreKey]*QC),
		byInstance: make(map[string]certStoreKey), byRound: make(map[int]map[int]*QC),
	}
}

func newCertStoreKey(nodeId string, nodeHash hashTools.Hash) certStoreKey {
	return certStoreKey{
		nodeID:   nodeId,
		nodeHash: string(nodeHash),
	}
}

func (s *VerifiedCertStore) HasVerifiedQC(nodeId string, nodeHash hashTools.Hash) bool {
	if s == nil {
		return false
	}
	s.lock.RLock()
	defer s.lock.RUnlock()
	_, ok := s.verified[newCertStoreKey(nodeId, nodeHash)]
	return ok
}

func (s *VerifiedCertStore) MarkVerifiedQC(qc *QC) { s.PutVerifiedQC(qc) }

// setReferenceSink connects independently authenticated references to the CBC actor.
func (s *VerifiedCertStore) setReferenceSink(sink func(*QC)) {
	if s == nil {
		return
	}
	s.lock.Lock()
	s.referenceSink = sink
	s.lock.Unlock()
}

func (s *VerifiedCertStore) installReference(qc *QC) {
	if s == nil || qc == nil {
		return
	}
	s.lock.RLock()
	sink := s.referenceSink
	s.lock.RUnlock()
	if sink != nil {
		sink(cloneQC(qc))
	}
}

// PutVerifiedQC pins the first authenticated certificate for each instance.
func (s *VerifiedCertStore) PutVerifiedQC(qc *QC) {
	if s == nil || qc == nil || len(qc.NodeHash) == 0 || len(qc.QC) == 0 {
		return
	}
	kind, round, proposer, err := ExtractName(qc.NodeId)
	if err != nil || kind != "cbc" || round < 1 || proposer < 0 || GetCBCName(round, proposer) != qc.NodeId {
		return
	}
	s.lock.Lock()
	if !s.contextCurrentLocked() || s.committee > 0 && proposer >= s.committee {
		s.lock.Unlock()
		return
	}
	if _, exists := s.byInstance[qc.NodeId]; exists {
		s.lock.Unlock()
		return
	}
	key := newCertStoreKey(qc.NodeId, qc.NodeHash)
	s.verified[key] = struct{}{}
	s.qcs[key] = cloneQC(qc)
	s.byInstance[qc.NodeId] = key
	if s.byRound[round] == nil {
		s.byRound[round] = make(map[int]*QC)
	}
	s.byRound[round][proposer] = cloneQC(qc)
	s.lock.Unlock()
}

// Bind cached certificates to one verifier and session.
func (s *VerifiedCertStore) bindVerifier(verifier *thressign.ThresSignContext) bool {
	if s == nil || verifier == nil {
		return false
	}
	auth := verifier.AuthContext()
	if auth == nil {
		return false
	}
	epoch := auth.Session()
	s.lock.Lock()
	defer s.lock.Unlock()
	if s.verifier == nil {
		s.auth = auth
		s.verifier = verifier
		s.method = verifier.Method
		s.publicKey = verifier.PubKey
		s.crypto = verifier.CBC
		if verifier.CBC != nil {
			s.committee = verifier.CBC.Committee().N
		}
		s.epoch = epoch
	}
	return s.auth == auth && s.verifier == verifier && s.method == verifier.Method && s.publicKey == verifier.PubKey && s.crypto == verifier.CBC && s.epoch == epoch
}

func (s *VerifiedCertStore) contextCurrentLocked() bool {
	return s.verifier != nil && s.auth != nil && s.verifier.AuthContext() == s.auth && s.verifier.Method == s.method && s.verifier.PubKey == s.publicKey && s.verifier.CBC == s.crypto
}

func (s *VerifiedCertStore) matches(qc *QC, verifier *thressign.ThresSignContext) bool {
	if qc == nil || !s.bindVerifier(verifier) {
		return false
	}
	trusted, ok := s.GetVerifiedQC(qc.NodeId, qc.NodeHash)
	return ok && bytes.Equal(trusted.QC, qc.QC)
}

func (s *VerifiedCertStore) GetVerifiedRound(round, n int) []*NodeRef {
	if s == nil {
		return nil
	}
	s.lock.RLock()
	defer s.lock.RUnlock()
	if !s.contextCurrentLocked() {
		return nil
	}
	refs := make([]*NodeRef, 0, len(s.byRound[round]))
	for proposer := 0; proposer < n; proposer++ {
		if qc := s.byRound[round][proposer]; qc != nil {
			refs = append(refs, NewNodeRef(qc.NodeId, cloneHash(qc.NodeHash), qc))
		}
	}
	return refs
}

func (s *VerifiedCertStore) GetVerifiedInstance(name string) (*QC, bool) {
	if s == nil {
		return nil, false
	}
	s.lock.RLock()
	defer s.lock.RUnlock()
	if !s.contextCurrentLocked() {
		return nil, false
	}
	key, ok := s.byInstance[name]
	if !ok {
		return nil, false
	}
	return cloneQC(s.qcs[key]), true
}

func (s *VerifiedCertStore) GetVerifiedQC(nodeId string, nodeHash hashTools.Hash) (*QC, bool) {
	if s == nil {
		return nil, false
	}
	s.lock.RLock()
	defer s.lock.RUnlock()
	if !s.contextCurrentLocked() {
		return nil, false
	}
	qc, ok := s.qcs[newCertStoreKey(nodeId, nodeHash)]
	if !ok {
		return nil, false
	}
	return cloneQC(qc), true
}

func (s *VerifiedCertStore) setBodySink(sink func(string)) {
	if s == nil {
		return
	}
	s.lock.Lock()
	s.bodySink = sink
	s.lock.Unlock()
}

func (s *VerifiedCertStore) bodyRecovered(name string) {
	if s == nil {
		return
	}
	s.lock.RLock()
	sink := s.bodySink
	s.lock.RUnlock()
	if sink != nil {
		sink(name)
	}
}

func (s *VerifiedCertStore) setCommittee(n int) {
	if s == nil {
		return
	}
	s.lock.Lock()
	if s.committee == 0 {
		s.committee = n
	}
	s.lock.Unlock()
}

func (s *VerifiedCertStore) markBodyPresent(name string, hash hashTools.Hash) {
	if s == nil || len(hash) == 0 {
		return
	}
	s.lock.Lock()
	if s.bodyPresent == nil {
		s.bodyPresent = make(map[certStoreKey]bool)
	}
	s.bodyPresent[newCertStoreKey(name, hash)] = true
	s.lock.Unlock()
}

func (s *VerifiedCertStore) HasBody(name string, hash hashTools.Hash) bool {
	if s == nil {
		return false
	}
	s.lock.RLock()
	defer s.lock.RUnlock()
	return s.contextCurrentLocked() && s.bodyPresent[newCertStoreKey(name, hash)]
}
