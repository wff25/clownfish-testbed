package dag

import (
	"sync"

	"clownfish/src/utils/hashTools"
)

type VerifiedCertStore struct {
	lock     sync.RWMutex
	verified map[certStoreKey]struct{}
	qcs      map[certStoreKey]*QC
}

type certStoreKey struct {
	nodeID   string
	nodeHash string
}

func NewVerifiedCertStore() *VerifiedCertStore {
	return &VerifiedCertStore{
		verified: make(map[certStoreKey]struct{}),
		qcs:      make(map[certStoreKey]*QC),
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

func (s *VerifiedCertStore) MarkVerifiedQC(qc *QC) {
	if s == nil || qc == nil || len(qc.NodeHash) == 0 || len(qc.QC) == 0 {
		return
	}
	s.lock.Lock()
	defer s.lock.Unlock()
	s.verified[newCertStoreKey(qc.NodeId, qc.NodeHash)] = struct{}{}
}

func (s *VerifiedCertStore) PutVerifiedQC(qc *QC) {
	if s == nil || qc == nil || len(qc.NodeHash) == 0 || len(qc.QC) == 0 {
		return
	}
	s.lock.Lock()
	defer s.lock.Unlock()
	key := newCertStoreKey(qc.NodeId, qc.NodeHash)
	s.verified[key] = struct{}{}
	s.qcs[key] = cloneQC(qc)
}

func (s *VerifiedCertStore) GetVerifiedQC(nodeId string, nodeHash hashTools.Hash) (*QC, bool) {
	if s == nil {
		return nil, false
	}
	s.lock.RLock()
	defer s.lock.RUnlock()
	qc, ok := s.qcs[newCertStoreKey(nodeId, nodeHash)]
	if !ok {
		return nil, false
	}
	return cloneQC(qc), true
}
