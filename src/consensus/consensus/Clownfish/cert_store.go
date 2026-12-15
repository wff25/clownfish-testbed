package dag

import (
	"bytes"
	"clownfish/src/utils/hashTools"
	thressign "clownfish/src/utils/thresSign"
	"errors"
	"sort"
	"strconv"
	"strings"
	"sync"
)

type VerifiedCertStore struct {
	changed            chan struct{}
	highestRound       int
	bodies             map[certStoreKey]bool
	tcMode             bool
	balancedBroadcast  bool
	lock               sync.RWMutex
	verified           map[certStoreKey]struct{}
	verifier           *thressign.ThresSignContext
	auth               *thressign.AuthContext
	method             thressign.ThresSignMethod
	publicKey          thressign.PublicKey
	crypto             thressign.CBCCrypto
	instances          map[string]*QC
	qcs                map[certStoreKey]*QC
	roundQCs           map[int]map[int]*QC
	verifiedRounds     []int
	referenceSink      func(*QC)
	certificateSink    func(*QC)
	bodySink           func(string)
	newRoundVerified   map[newRoundCertKey]struct{}
	newRoundInflight   map[newRoundCertKey]*newRoundCertVerification
	newRoundBoundScope string
}

type newRoundCertKey struct {
	scope string
	certStoreKey
	signature string
}

type newRoundCertVerification struct {
	done chan struct{}
	err  error
}

type certStoreKey struct {
	nodeID   string
	nodeHash string
}

func NewVerifiedCertStore() *VerifiedCertStore {
	return &VerifiedCertStore{
		changed:   make(chan struct{}),
		bodies:    make(map[certStoreKey]bool),
		verified:  make(map[certStoreKey]struct{}),
		instances: make(map[string]*QC),
		qcs:       make(map[certStoreKey]*QC),
		roundQCs:  make(map[int]map[int]*QC),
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

// Cache hits require identical QC bytes and verification context.
func (s *VerifiedCertStore) matches(qc *QC, verifier *thressign.ThresSignContext) bool {
	if qc == nil || s == nil || s.bindContext(verifier) != nil {
		return false
	}
	s.lock.RLock()
	defer s.lock.RUnlock()
	trusted := s.qcs[newCertStoreKey(qc.NodeId, qc.NodeHash)]
	return trusted != nil && bytes.Equal(trusted.QC, qc.QC)
}

func (s *VerifiedCertStore) setCertificateSink(sink func(*QC)) {
	if s == nil {
		return
	}
	s.lock.Lock()
	s.certificateSink = sink
	s.lock.Unlock()
}

// GetVerifiedRound breaks ties by hash.
func (s *VerifiedCertStore) GetVerifiedRound(round, n int) []*QC {
	if s == nil || round < 1 || n < 1 {
		return nil
	}
	s.lock.RLock()
	defer s.lock.RUnlock()
	result := make([]*QC, 0, n)
	for proposer := 0; proposer < n; proposer++ {
		if qc := s.roundQCs[round][proposer]; qc != nil {
			result = append(result, cloneQC(qc))
		}
	}
	return result
}

// verifyNewRoundQC defers installation until the entire bundle passes.
func (s *VerifiedCertStore) verifyNewRoundQC(scope string, qc *QC, sign *thressign.ThresSignContext) error {
	if err := validateNodeQCScope(qc, sign); err != nil {
		return err
	}
	if s == nil {
		return ValidateNodeQC(qc.NodeId, qc.NodeHash, qc, sign)
	}
	key := newRoundCertKey{scope: scope, certStoreKey: newCertStoreKey(qc.NodeId, qc.NodeHash), signature: string(qc.QC)}
	s.lock.Lock()
	if s.newRoundVerified == nil {
		s.newRoundVerified = make(map[newRoundCertKey]struct{})
		s.newRoundInflight = make(map[newRoundCertKey]*newRoundCertVerification)
	}
	if _, ok := s.newRoundVerified[key]; ok {
		s.lock.Unlock()
		return nil
	}
	// Only reuse CBC verification in the same committee and signing domain.
	if trusted := s.qcs[key.certStoreKey]; s.newRoundBoundScope == scope && trusted != nil && bytes.Equal(trusted.QC, qc.QC) {
		s.newRoundVerified[key] = struct{}{}
		s.lock.Unlock()
		return nil
	}
	if pending := s.newRoundInflight[key]; pending != nil {
		s.lock.Unlock()
		<-pending.done
		return pending.err
	}
	pending := &newRoundCertVerification{done: make(chan struct{})}
	s.newRoundInflight[key] = pending
	s.lock.Unlock()
	err := ValidateNodeQC(qc.NodeId, qc.NodeHash, qc, sign)
	s.lock.Lock()
	pending.err = err
	if err == nil {
		s.newRoundVerified[key] = struct{}{}
	}
	delete(s.newRoundInflight, key)
	close(pending.done)
	s.lock.Unlock()
	return err
}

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

func (s *VerifiedCertStore) PutVerifiedQC(qc *QC) {
	if s == nil || qc == nil || len(qc.NodeHash) == 0 || len(qc.QC) == 0 {
		return
	}
	s.lock.Lock()
	key := newCertStoreKey(qc.NodeId, qc.NodeHash)
	// The first certified hash and signature are immutable.
	if old := s.instances[qc.NodeId]; old != nil {
		s.lock.Unlock()
		return
	}
	s.instances[qc.NodeId] = cloneQC(qc)
	close(s.changed)
	s.changed = make(chan struct{})
	s.verified[key] = struct{}{}
	s.qcs[key] = cloneQC(qc)
	parts := strings.Split(qc.NodeId, "-")
	if len(parts) == 3 && parts[0] == "cbc" {
		round, roundErr := strconv.Atoi(parts[1])
		proposer, proposerErr := strconv.Atoi(parts[2])
		if roundErr == nil && proposerErr == nil && round > 0 && proposer >= 0 && GetCBCName(round, proposer) == qc.NodeId {
			if s.roundQCs[round] == nil {
				s.roundQCs[round] = make(map[int]*QC)
				at := sort.SearchInts(s.verifiedRounds, round)
				s.verifiedRounds = append(s.verifiedRounds, 0)
				copy(s.verifiedRounds[at+1:], s.verifiedRounds[at:])
				s.verifiedRounds[at] = round
			}
			s.roundQCs[round][proposer] = cloneQC(qc)
			if round > s.highestRound {
				s.highestRound = round
			}
		}
	}
	sink := s.certificateSink
	s.lock.Unlock()
	if sink != nil {
		sink(cloneQC(qc))
	}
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

// bindContext pins the verifier and committee at startup.
func (s *VerifiedCertStore) bindContext(sign *thressign.ThresSignContext) error {
	if s == nil {
		return nil
	}
	if sign == nil || sign.Method == nil || sign.PubKey == nil || sign.AuthContext() == nil {
		return errors.New("QC: missing verifier context")
	}
	s.lock.Lock()
	defer s.lock.Unlock()
	if s.verifier == nil {
		s.verifier, s.auth, s.method, s.publicKey, s.crypto = sign, sign.AuthContext(), sign.Method, sign.PubKey, sign.CBC
	}
	if s.verifier != sign || s.auth != sign.AuthContext() || s.method != sign.Method || s.publicKey != sign.PubKey || s.crypto != sign.CBC {
		return errors.New("QC: certificate store belongs to another verifier context")
	}
	return nil
}

func (s *VerifiedCertStore) GetVerifiedInstance(name string) (*QC, bool) {
	if s == nil {
		return nil, false
	}
	s.lock.RLock()
	defer s.lock.RUnlock()
	qc := s.instances[name]
	return cloneQC(qc), qc != nil
}

func (s *VerifiedCertStore) HighestVerifiedRound() int {
	if s == nil {
		return 0
	}
	s.lock.RLock()
	defer s.lock.RUnlock()
	return s.highestRound
}

func (s *VerifiedCertStore) Changed() <-chan struct{} {
	s.lock.RLock()
	defer s.lock.RUnlock()
	return s.changed
}

// Track bodies by certified hash independently of DAG availability.
func (s *VerifiedCertStore) markBodyPresent(name string, hash hashTools.Hash) {
	if s == nil || name == "" || len(hash) == 0 {
		return
	}
	s.lock.Lock()
	defer s.lock.Unlock()
	s.bodies[newCertStoreKey(name, hash)] = true
}

func (s *VerifiedCertStore) HasVerifiedBody(name string, hash hashTools.Hash) bool {
	if s == nil {
		return false
	}
	s.lock.RLock()
	defer s.lock.RUnlock()
	return s.bodies[newCertStoreKey(name, hash)]
}
