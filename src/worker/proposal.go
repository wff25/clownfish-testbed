package worker

import "clownfish/src/utils/serialize"

const proposalEnvelopeVersion = 2

type ProposalEnvelope struct {
	Version           int          `json:"version"`
	CreatorID         int          `json:"creator_id"`
	ProposalSeq       int          `json:"proposal_seq"`
	CreatedAtUnixNano int64        `json:"created_at_unix_nano"`
	BatchRefs         []*BatchInfo `json:"batch_refs,omitempty"`

	// Read older batches. New batches use BatchRefs.
	Batches []*BatchInfo `json:"batches,omitempty"`
}

func newWorkerProposalEnvelope(creatorID, seq int, createdAtUnixNano int64, refs []*BatchInfo) *ProposalEnvelope {
	return &ProposalEnvelope{
		Version:           proposalEnvelopeVersion,
		CreatorID:         creatorID,
		ProposalSeq:       seq,
		CreatedAtUnixNano: createdAtUnixNano,
		BatchRefs:         refs,
	}
}

func normalizeBatchRef(info *BatchInfo) {
	if info == nil {
		return
	}
	if info.TxCount == 0 && info.IndexTo > info.IndexFrom {
		info.TxCount = info.IndexTo - info.IndexFrom
	}
}

func parseProposalEnvelope(data []byte) (*ProposalEnvelope, error) {
	envelope, err := serialize.Parse[ProposalEnvelope](data)
	if err == nil {
		if envelope.BatchRefs == nil && len(envelope.Batches) > 0 {
			envelope.BatchRefs = envelope.Batches
		}
		for _, ref := range envelope.BatchRefs {
			normalizeBatchRef(ref)
		}
		return envelope, nil
	}

	batchInfos, batchErr := serialize.Parse[[]*BatchInfo](data)
	if batchErr != nil {
		return nil, err
	}
	for _, ref := range *batchInfos {
		normalizeBatchRef(ref)
	}
	return &ProposalEnvelope{
		Version:   1,
		BatchRefs: *batchInfos,
		Batches:   *batchInfos,
	}, nil
}
