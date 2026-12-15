package dag

import (
	"bytes"

	"clownfish/src/utils/hashTools"
)

// Snapshots share immutable nodes, hashes and certificates.
type cbcProgress struct {
	node         *NodeClownfish
	hash         hashTools.Hash
	qc           *QC
	firstMessage bool
	needsFetch   bool
}

// CountDoneCBC advances these markers only after successful graph updates.
type cbcConsumedProgress struct {
	firstMessage  hashTools.Hash
	admitted      *QC
	readyObserved *QC
}

func (cbc *CBCHandler) deliverableLocked() bool {
	return cbc.State.ConseunsusDone && cbc.State.DataFetchingDone &&
		cbc.proposedNode != nil && cbc.verifiedBodyHash.Equal(cbc.nodeHash) &&
		cbc.nodeQC != nil && cbc.nodeQC.NodeId == cbc.CBCId && cbc.nodeQC.NodeHash.Equal(cbc.nodeHash)
}

func (cbc *CBCHandler) progressSnapshot() cbcProgress {
	cbc.RLock()
	defer cbc.RUnlock()
	progress := cbcProgress{hash: cbc.nodeHash, firstMessage: cbc.State.FirstMessageReceived,
		needsFetch: cbc.State.ConseunsusDone && !cbc.State.DataFetchingDone && cbc.nodeHash != nil}
	if cbc.State.DataFetchingDone && cbc.proposedNode != nil && cbc.verifiedBodyHash.Equal(cbc.nodeHash) {
		progress.node = cbc.proposedNode
	}
	if cbc.State.ConseunsusDone && cbc.nodeQC != nil && cbc.nodeQC.NodeId == cbc.CBCId && cbc.nodeQC.NodeHash.Equal(cbc.nodeHash) {
		progress.qc = cbc.nodeQC
	}
	return progress
}

func sameCBCProgressQC(previous, current *QC) bool {
	return previous != nil && (previous == current || (previous.NodeId == current.NodeId && previous.NodeHash.Equal(current.NodeHash) &&
		bytes.Equal(previous.QC, current.QC)))
}
