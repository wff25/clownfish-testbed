package dag

import (
	"bytes"
	"errors"
	"sync"
)

// InstallVerifiedQC uses the exact QC from the local store.
func (cbc *CBCHandler) InstallVerifiedQC(qc *QC) error {
	if qc == nil || qc.NodeId != cbc.CBCId {
		return errors.New("reference QC: instance mismatch")
	}
	kind, round, proposer, err := ExtractName(qc.NodeId)
	if err != nil || kind != "cbc" || round < 1 || proposer != cbc.Leader || proposer < 0 || proposer >= cbc.N {
		return errors.New("reference QC: invalid instance")
	}
	if cbc.certStore.bindContext(cbc.thresSign) != nil {
		return errors.New("reference QC: certificate context mismatch")
	}
	trusted, ok := cbc.certStore.GetVerifiedQC(qc.NodeId, qc.NodeHash)
	if !ok || !bytes.Equal(trusted.QC, qc.QC) {
		return errors.New("reference QC: no exact authenticated certificate")
	}
	cbc.Lock()
	if cbc.State.ConseunsusDone {
		if cbc.nodeQC == nil || !cbc.nodeHash.Equal(trusted.NodeHash) || !bytes.Equal(cbc.nodeQC.QC, trusted.QC) {
			cbc.Unlock()
			return errors.New("reference QC: pinned certificate conflict")
		}
		cbc.Unlock()
		return nil
	}
	if len(cbc.nodeHash) > 0 && !cbc.nodeHash.Equal(trusted.NodeHash) {
		// Discard the conflicting proposal and fetch the certified body.
		cbc.proposedNode = nil
		cbc.verifiedBodyHash = nil
		cbc.State.DataFetchingDone = false
		cbc.State.FirstMessageReceived = false
		if cbc.balanced != nil {
			delete(cbc.messages[CBC_PROPOSE], cbc.Leader)
		}
		cbc.bodyDone = make(chan struct{})
		cbc.bodyDoneOnce = sync.Once{}
	}
	// Treat the stored QC and its hash as immutable.
	cbc.nodeHash = trusted.NodeHash
	cbc.nodeQC = trusted
	cbc.State.ConseunsusDone = true
	if cbc.proposedNode != nil && cbc.verifiedBodyHash.Equal(cbc.nodeHash) {
		cbc.State.DataFetchingDone = true
	}
	cbc.Unlock()
	go cbc.BroadcastDone()
	return nil
}

// The pinned identity covers the verified header and body.
func (cbc *CBCHandler) finishValidatedBodyLocked() {
	cbc.verifiedBodyHash = cbc.nodeHash
	cbc.State.DataFetchingDone = true
	cbc.certStore.markBodyPresent(cbc.CBCId, cbc.nodeHash)
	if cbc.bodyDone != nil {
		cbc.bodyDoneOnce.Do(func() { close(cbc.bodyDone); cbc.certStore.bodyRecovered(cbc.CBCId) })
	}
}

func (cbc *CBCHandler) authorizeFetchPeer(peer int) bool {
	cbc.Lock()
	defer cbc.Unlock()
	if !cbc.State.ConseunsusDone || cbc.State.DataFetchingDone || peer < 0 || peer >= cbc.N || peer == cbc.I {
		return false
	}
	if cbc.requestedPeers == nil {
		cbc.requestedPeers = make(map[int]bool)
	}
	cbc.requestedPeers[peer] = true
	return true
}

func (cbc *CBCHandler) BodyDone() <-chan struct{} {
	cbc.RLock()
	defer cbc.RUnlock()
	return cbc.bodyDone
}
