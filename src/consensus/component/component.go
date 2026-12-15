package component

import (
	"context"

	"clownfish/src/byzantine"
)

type NetworkBase interface {
	N() int // committee size
	I() int // local replica ID
	Write(msg []byte, to int) error
	Read() ([]byte, int, error)                                   // blocks until a message arrives
	WriteWithReply(msg []byte, to int, replyCh chan []byte) error // buffered reply channel, or nil
	ReadAndReply() ([]byte, int, chan []byte, error)              // nil for one-way messages
}

type Network struct {
	NetworkBase
}

func NewNetwork(base NetworkBase) *Network {
	return &Network{base}
}

func (n *Network) CensorshipConfig() byzantine.Config {
	if provider, ok := n.NetworkBase.(interface{ CensorshipConfig() byzantine.Config }); ok {
		return provider.CensorshipConfig()
	}
	return byzantine.Config{}
}

func (n *Network) WriteContext(ctx context.Context, msg []byte, to int) error {
	if writer, ok := n.NetworkBase.(interface {
		WriteContext(context.Context, []byte, int) error
	}); ok {
		return writer.WriteContext(ctx, msg, to)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return n.Write(msg, to)
}

func (n *Network) Broadcast(msg []byte) {
	for i := range n.N() {
		n.Write(msg, i)
	}
}

func (n *Network) BroadcastExceptSelf(msg []byte) {
	for i := range n.N() {
		if i != n.I() {
			n.Write(msg, i)
		}
	}
}

func (n *Network) BroadcastWithReply(msg []byte, replyChs chan []byte) {
	for i := range n.N() {
		n.WriteWithReply(msg, i, replyChs)
	}
}

func (n *Network) BroadcastWithReplyExceptSelf(msg []byte, replyChs chan []byte) {
	for i := range n.N() {
		if i != n.I() {
			n.WriteWithReply(msg, i, replyChs)
		}
	}
}

type Database interface {
	Put(key []byte, value []byte) error
	Get(key []byte) ([]byte, error) // nil for a missing key
}

type BatchDatabase interface {
	PutBatch(keys [][]byte, values [][]byte) error
	GetBatch(keys [][]byte) ([][]byte, error)
}

type ViewDatabase interface {
	View(key []byte, fn func(value []byte) error) error
	ViewBatch(keys [][]byte, fn func(values [][]byte) error) error
}

type DeleteDatabase interface {
	Delete(key []byte) error
	DeleteBatch(keys [][]byte) error
}

type BucketDatabase interface {
	PutBucket(bucketName string, key []byte, value []byte) error
	GetBucket(bucketName string, key []byte) ([]byte, error)
	ViewBucket(bucketName string, key []byte, fn func(value []byte) error) error
	DeleteBucket(bucketName string, key []byte) error
}

type BatchBucketDatabase interface {
	PutBatchBucket(bucketName string, keys [][]byte, values [][]byte) error
	GetBatchBucket(bucketName string, keys [][]byte) ([][]byte, error)
	ViewBatchBucket(bucketName string, keys [][]byte, fn func(values [][]byte) error) error
	DeleteBatchBucket(bucketName string, keys [][]byte) error
}

type Proposal interface {
	Generate() []byte
	GenerateExcept(rem, mod int, except [][]byte) []byte // exclude prior batches and select the requested partition
	Validate([]byte) error
	Commit([]byte)
}

type AngelfishActiveProposerController interface {
	SetAngelfishActiveProposers(currentView int, nextActiveProposers []int)
}

type ProposalCommitterWithInfo interface {
	CommitWithInfo(data []byte, view int)
}

func CommitProposalWithInfo(proposal Proposal, data []byte, view int) {
	if committer, ok := proposal.(ProposalCommitterWithInfo); ok {
		committer.CommitWithInfo(data, view)
		return
	}
	proposal.Commit(data)
}

// ProposalObserver receives complete vertex payloads.
type ProposalObserver interface {
	ObserveProposal(data []byte)
}
