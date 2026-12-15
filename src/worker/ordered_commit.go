package worker

import (
	"bytes"
	"fmt"
	"sync"

	"clownfish/src/consensus/component"
	"clownfish/src/utils/hashTools"
)

// Retain only vertex identities to detect conflicting replay of consumed entries.
type commitIdentity struct {
	vertex string
	hash   string
}

type orderedTxPosition struct {
	seq                uint64
	batch, transaction int
}

type orderedCommitSlot struct {
	d        component.CommitDescriptor
	envelope *ProposalEnvelope
	key      string
	prepared bool
	ready    bool
}

type orderedCommitState struct {
	drainWG      sync.WaitGroup
	mu           sync.Mutex
	slots        map[uint64]*orderedCommitSlot
	nextRegister uint64
	nextConsume  uint64
	registered   uint64
	consumed     uint64
	records      []commitIdentity
	blocked      string
	running      bool
	dirty        bool
}

// Register entries in sequence order and recover missing payloads asynchronously.
func (w *Worker) RegisterOrderedCommit(d component.CommitDescriptor) {
	d = d.Clone()
	s := &w.orderedCommits
	s.mu.Lock()
	if s.slots == nil {
		s.slots = make(map[uint64]*orderedCommitSlot)
		s.nextRegister, s.nextConsume = 1, 1
	}
	if d.Seq == 0 || d.Vertex == "" || len(d.Hash) == 0 {
		s.blocked = "invalid commit descriptor"
		s.mu.Unlock()
		return
	}
	if d.Seq < s.nextConsume {
		// Reject conflicting replays of a sequence number.
		if d.Seq <= uint64(len(s.records)) {
			r := s.records[d.Seq-1]
			if r.vertex != d.Vertex || r.hash != string(d.Hash) {
				s.blocked = "conflicting consumed commit descriptor"
			}
		}
		s.mu.Unlock()
		return
	}
	if old := s.slots[d.Seq]; old != nil {
		if old.d.Vertex != d.Vertex || !bytes.Equal(old.d.Hash, d.Hash) || !bytes.Equal(old.d.Proposal, d.Proposal) {
			s.blocked = "conflicting commit descriptor"
		}
		s.mu.Unlock()
		return
	}
	s.slots[d.Seq] = &orderedCommitSlot{d: d}
	for {
		slot := s.slots[s.nextRegister]
		if slot == nil {
			break
		}
		d := slot.d
		s.registered++
		if len(s.records) < 20000 {
			s.records = append(s.records, commitIdentity{d.Vertex, string(d.Hash)})
		}
		s.nextRegister++
	}
	s.mu.Unlock()
	w.kickOrderedCommitDrain()
}

func (w *Worker) kickOrderedCommitDrain() {
	s := &w.orderedCommits
	s.mu.Lock()
	if s.nextRegister == 0 || s.blocked != "" || w.context.Err() != nil {
		s.mu.Unlock()
		return
	}
	s.dirty = true
	if s.running {
		s.mu.Unlock()
		return
	}
	s.running = true
	s.drainWG.Add(1)
	s.mu.Unlock()
	go w.drainOrderedCommits()
}

func (w *Worker) blockOrderedCommit(err error) {
	s := &w.orderedCommits
	s.mu.Lock()
	s.blocked = err.Error()
	s.mu.Unlock()
}

func (w *Worker) drainOrderedCommits() {
	defer w.orderedCommits.drainWG.Done()
	s := &w.orderedCommits
	for {
		s.mu.Lock()
		s.dirty = false
		slots := make([]*orderedCommitSlot, 0, s.registered-s.consumed)
		for seq := s.nextConsume; seq < s.nextRegister; seq++ {
			slots = append(slots, s.slots[seq])
		}
		s.mu.Unlock()
		// Start later fetches even if the first payload is missing.
		for _, slot := range slots {
			if !slot.prepared {
				env, err := parseProposalEnvelope(slot.d.Proposal)
				if err != nil {
					w.blockOrderedCommit(fmt.Errorf("seq %d proposal: %w", slot.d.Seq, err))
					break
				}
				slot.envelope, slot.key, slot.prepared = env, hashTools.Sha256(slot.d.Proposal).String(), true
			}
			w.batchLock.Lock()
			missing := w.missingRefsLocked(slot.envelope)
			if len(missing) > 0 {
				w.queuePendingProposalLocked(slot.key, slot.d.Proposal, slot.envelope, slot.d.DecisionAt.UnixNano(), float64(slot.d.DecisionAt.Sub(w.startTime)), slot.d.Round)
				if p := w.pendingProposals[slot.key]; p != nil && p.OrderedSeq == 0 {
					p.OrderedSeq = slot.d.Seq
				}
			}
			w.batchLock.Unlock()
			slot.ready = len(missing) == 0
			for _, ref := range missing {
				w.ensureBatchFetch(ref)
			}
		}
		for {
			s.mu.Lock()
			slot := s.slots[s.nextConsume]
			blocked := s.blocked != ""
			s.mu.Unlock()
			if blocked || slot == nil || !slot.prepared || !slot.ready {
				break
			}
			w.batchLock.Lock()
			batches := make([]*Batch, 0, len(slot.envelope.BatchRefs))
			refs := make([]*BatchInfo, 0, len(slot.envelope.BatchRefs))
			ready := true
			for _, ref := range slot.envelope.BatchRefs {
				if ref != nil {
					if _, done := w.committedDigests[ref.DigestKey()]; done {
						continue
					}
				}
				batch, ok := w.resolveWorkerBatchLocked(ref)
				if !ok {
					ready = false
					break
				}
				batches, refs = append(batches, batch), append(refs, cloneBatchInfo(ref))
			}
			w.batchLock.Unlock()
			if !ready {
				w.blockOrderedCommit(fmt.Errorf("seq %d lost ready payload", slot.d.Seq))
				break
			}
			w.processResolvedProposal(slot.key, slot.envelope, batches, refs, slot.d.DecisionAt.UnixNano(), float64(slot.d.DecisionAt.Sub(w.startTime)), slot.d.Round, slot.d.Seq)
			s.mu.Lock()
			delete(s.slots, slot.d.Seq)
			s.consumed++
			s.nextConsume++
			s.mu.Unlock()
		}
		s.mu.Lock()
		if s.dirty && s.blocked == "" {
			s.mu.Unlock()
			continue
		}
		s.running = false
		s.mu.Unlock()
		return
	}
}
