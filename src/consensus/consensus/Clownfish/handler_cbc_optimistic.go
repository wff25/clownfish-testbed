package dag

import (
	"bytes"
	"clownfish/src/utils/hashTools"
	thressign "clownfish/src/utils/thresSign"
	"fmt"
	"sync"
)

// Only individually verified shares may enter the ECHO map or fetch hints.
type optimisticCBC struct {
	mu                  sync.Mutex
	pending             map[int]*CBCMessage
	order               []int
	tokens              []any
	attempted, fallback bool
}

func (cbc *CBCHandler) HandleProposeEcho(msg CBCMessage) ([]*SendTuple, error) {
	if cbc.thresSign == nil || cbc.thresSign.CBC == nil {
		return nil, fmt.Errorf("missing CBC signer")
	}
	s := &cbc.optimistic
	s.mu.Lock()
	defer s.mu.Unlock()
	c := cbc.thresSign.CBC
	cbc.RLock()
	matches := msg.Type == CBC_PROPOSE_ECHO && msg.OECShare == nil && msg.NodeId == cbc.CBCId && msg.From >= 0 && msg.From < cbc.N && len(cbc.nodeHash) > 0 && cbc.nodeHash.Equal(msg.NodeHash)
	done := cbc.State.ConseunsusDone
	_, accepted := cbc.messages[CBC_PROPOSE_ECHO][msg.From]
	cbc.RUnlock()
	if !matches {
		return nil, fmt.Errorf("optimistic ECHO instance/member/hash mismatch")
	}
	if done || accepted {
		return nil, nil
	}
	if s.fallback {
		err := cbc.admitFallbackEcho(msg)
		sends, driveErr := cbc.driveOptimistic()
		if err != nil {
			return sends, err
		}
		return sends, driveErr
	}
	if previous := s.pending[msg.From]; previous != nil {
		if bytes.Equal(previous.SignShare, msg.SignShare) {
			return nil, nil
		}
		// Verify conflicting shares before reserving the sender's slot.
		cbc.startFallback()
		err := cbc.admitFallbackEcho(msg)
		sends, driveErr := cbc.driveOptimistic()
		if err != nil {
			return sends, err
		}
		return sends, driveErr
	}
	authBase, err := cbc.thresSign.AuthBytes(CBCDomain, msg.MessageBaseBytes())
	if err != nil {
		return nil, err
	}
	token, err := c.CandidateShare(msg.From, authBase, msg.SignShare)
	if err != nil {
		return nil, err
	}
	committee := c.Committee()
	if committee.N != cbc.N || !thressign.ValidThreshold(cbc.N, cbc.F, committee.Threshold) {
		return nil, fmt.Errorf("optimistic CBC context mismatch")
	}
	msg.SignShare = append(thressign.SignShare(nil), msg.SignShare...)
	msg.NodeHash = append(hashTools.Hash(nil), msg.NodeHash...)
	if s.pending == nil {
		s.pending = make(map[int]*CBCMessage)
	}
	s.pending[msg.From] = &msg
	s.order = append(s.order, msg.From)
	s.tokens = append(s.tokens, token)
	return cbc.driveOptimistic()
}

func (cbc *CBCHandler) admitFallbackEcho(msg CBCMessage) error {
	cbc.RLock()
	_, exists := cbc.messages[CBC_PROPOSE_ECHO][msg.From]
	cbc.RUnlock()
	if exists {
		return nil
	}
	if err := cbc.verifyMessage(&msg); err != nil {
		return err
	}
	cbc.Lock()
	cbc.messages[CBC_PROPOSE_ECHO][msg.From] = &msg
	cbc.acceptedEchoOrder = append(cbc.acceptedEchoOrder, msg.From)
	cbc.addFetchCandidateLocked(msg.From)
	cbc.Unlock()
	return nil
}

func (cbc *CBCHandler) startFallback() {
	s := &cbc.optimistic
	if s.fallback {
		return
	}
	s.fallback = true
	// Recheck all buffered shares, including arrivals after quorum.
	for _, id := range s.order {
		_ = cbc.admitFallbackEcho(*s.pending[id])
	}
	s.pending = nil
	s.tokens = nil
	s.order = nil
}

func (cbc *CBCHandler) maybeOptimisticPrepare() ([]*SendTuple, error) {
	cbc.optimistic.mu.Lock()
	defer cbc.optimistic.mu.Unlock()
	return cbc.driveOptimistic()
}

// Caller holds optimistic.mu. The CBC lock still protects shared state.
func (cbc *CBCHandler) driveOptimistic() ([]*SendTuple, error) {
	s := &cbc.optimistic
	cbc.RLock()
	done := cbc.State.ConseunsusDone
	ready := cbc.readyToPrepareLocked()
	count := len(cbc.messages[CBC_PROPOSE_ECHO])
	nodeHash := append(hashTools.Hash(nil), cbc.nodeHash...)
	cbc.RUnlock()
	if done {
		return nil, nil
	}
	if !ready {
		return nil, nil
	}
	var qc *QC
	if s.fallback {
		if count < cbc.N-cbc.F {
			return nil, nil
		}
		cbc.RLock()
		msgs := make(map[int]*CBCMessage, count)
		for id, msg := range cbc.messages[CBC_PROPOSE_ECHO] {
			msgs[id] = msg
		}
		cbc.RUnlock()
		var ok bool
		qc, ok = cbc.generateQC(msgs)
		if !ok {
			return nil, fmt.Errorf("fallback QC generation failed")
		}
	} else {
		q := cbc.N - cbc.F
		if s.attempted || len(s.tokens) < q {
			return nil, nil
		}
		s.attempted = true // Before invoking crypto: at most one optimistic attempt.
		c := cbc.thresSign.CBC
		base := cbc.messageBase(nodeHash)
		authBase, scopeErr := cbc.thresSign.AuthBytes(CBCDomain, base.MessageBaseBytes())
		if scopeErr != nil {
			return nil, scopeErr
		}
		verified, err := c.CombineCandidates(authBase, s.tokens[:q], cbc.N, cbc.F)
		if err != nil {
			cbc.startFallback()
			return cbc.driveOptimistic()
		}
		qc = NewQC(cbc.CBCId, nodeHash, verified)
		s.pending = nil
		s.tokens = nil
		s.order = nil
	}
	cbc.Lock()
	if cbc.State.ConseunsusDone {
		cbc.Unlock()
		return nil, nil
	}
	cbc.State.ConseunsusDone = true
	cbc.nodeQC = cloneQC(qc)
	cbc.certStore.MarkVerifiedQC(qc)
	cbc.Unlock()
	go cbc.BroadcastDone()
	return cbc.CBCMessageToBroadcastSendList(cbc.newMessage(cbc.I, CBC_PREPARE, qc.NodeHash, nil, qc, nil)), nil
}
