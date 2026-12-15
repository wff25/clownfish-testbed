package dag

import (
	thressign "clownfish/src/utils/thresSign"
)

func cloneSupport(m *SupportMessage) *SupportMessage {
	c := *m
	c.VoteShare = append(thressign.SignShare(nil), m.VoteShare...)
	c.CommitShare = append(thressign.SignShare(nil), m.CommitShare...)
	c.SignShare = append(thressign.SignShare(nil), m.SignShare...)
	c.Certificate = append(thressign.Signature(nil), m.Certificate...)
	c.Signers = append([]int(nil), m.Signers...)
	return &c
}

func (h *SupportHandler) supportCrypto() thressign.SupportCrypto {
	if h.thresSign == nil {
		return nil
	}
	return h.thresSign.Support
}

// HandleSupport checks each contribution before adding it to a quorum.
func (h *SupportHandler) HandleSupport(msg SupportMessage) ([]*SendTuple, error) {
	h.operation.Lock()
	defer h.operation.Unlock()
	m := cloneSupport(&msg)
	if err := h.validateEnvelope(m); err != nil {
		return nil, err
	}
	if h.contributionAlreadyKnown(m) {
		return nil, nil
	}
	if c := h.supportCrypto(); c != nil && m.Type == SUPPORT {
		err := c.Candidate(m.From, m.VoteShare)
		if err == nil && m.Vote {
			err = c.Candidate(m.From, m.CommitShare)
		}
		if err != nil {
			return nil, err
		}
	}
	if err := h.verifyMessage(m); err != nil {
		return nil, err
	}
	return h.acceptSupport(*m)
}
