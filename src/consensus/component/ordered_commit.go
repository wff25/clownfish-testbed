package component

import "time"

// CommitDescriptor records one ordered vertex and its local decision time.
type CommitDescriptor struct {
	Seq        uint64
	Protocol   string
	Vertex     string
	Hash       []byte
	Proposal   []byte
	Round      int
	Source     int
	DecisionAt time.Time
}

func (d CommitDescriptor) Clone() CommitDescriptor {
	d.Hash = append([]byte(nil), d.Hash...)
	d.Proposal = append([]byte(nil), d.Proposal...)
	return d
}

// Register vertices in commit order, even with payloads pending.
type OrderedCommitRegistrar interface {
	RegisterOrderedCommit(CommitDescriptor)
}

// Publish descriptors in graph order after releasing the graph lock.
type OrderedCommitPublisher struct{}

func (*OrderedCommitPublisher) Publish(proposal Proposal, d CommitDescriptor) {
	d = d.Clone()
	if registrar, ok := proposal.(OrderedCommitRegistrar); ok {
		registrar.RegisterOrderedCommit(d)
		return
	}
	if observer, ok := proposal.(interface {
		CommitVertexWithInfoAt([]byte, int, string, string, time.Time)
	}); ok {
		observer.CommitVertexWithInfoAt(d.Proposal, d.Round, d.Protocol, d.Vertex, d.DecisionAt)
	} else if observer, ok := proposal.(interface {
		CommitVertexWithInfo([]byte, int, string, string)
	}); ok {
		observer.CommitVertexWithInfo(d.Proposal, d.Round, d.Protocol, d.Vertex)
	} else {
		CommitProposalWithInfo(proposal, d.Proposal, d.Round)
	}
}
