package dag

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"

	"clownfish/src/consensus/balanced"
	"clownfish/src/consensus/component"
	"clownfish/src/utils/hashTools"
	"clownfish/src/utils/serialize"
	thressign "clownfish/src/utils/thresSign"
)

// Use a separate packet type to preserve ordinary CBC encoding.
type balancedPacket struct {
	From int
	NodeMessageBase
	Type      TYPE
	Node      HashNode
	Justify   *QC
	SignShare thressign.SignShare
	OECShare  *balanced.OECShare
}

func (p *balancedPacket) cbcMessage() CBCMessage {
	return CBCMessage{From: p.From, NodeMessageBase: p.NodeMessageBase, Type: p.Type, Node: p.Node, Justify: p.Justify, SignShare: p.SignShare}
}

func parseBalancedPacket(wire []byte) (*balancedPacket, error) {
	if len(wire) > balanced.MaxOECWireMessageBytes {
		return nil, errors.New("balanced CBC message exceeds size limit")
	}
	return serialize.Parse[balancedPacket](wire)
}

// The CBC lock protects fragment state.
type balancedBroadcast struct {
	requestedPeers map[int]bool
	codec          *balanced.OECCodec
	initialHash    hashTools.Hash
	fragments      map[int]balancedFragment
}

type balancedFragment struct {
	hash  hashTools.Hash
	share balanced.OECShare
}

func (cbc *CBCHandler) initBalancedBroadcast() error {
	if !cbc.isAnchor || cbc.balanced != nil {
		return nil
	}
	codec, err := balanced.NewOECCodec(cbc.N, cbc.F)
	if err != nil {
		return err
	}
	cbc.balanced = &balancedBroadcast{codec: codec, requestedPeers: make(map[int]bool), fragments: make(map[int]balancedFragment)}
	return nil
}

// ECHO requires the original fragment, even after a body fetch.
func (cbc *CBCHandler) authorizeBalancedFetch(peer int) bool {
	cbc.Lock()
	defer cbc.Unlock()
	if peer < 0 || peer >= cbc.N || !cbc.State.ConseunsusDone || cbc.nodeQC == nil || cbc.State.DataFetchingDone {
		return false
	}
	cbc.balanced.requestedPeers[peer] = true
	return true
}

func (cbc *CBCHandler) proposeBalancedTargets(node HashNode) (map[int][]byte, error) {
	vertex, ok := node.(*NodeMultiLeaderClownfish)
	if cbc.balanced == nil || cbc.I != cbc.Leader || !ok || vertex == nil || !vertex.HasInlineProposal() {
		return nil, errors.New("balanced proposal: expected the anchor's full vertex")
	}
	vertex = vertex.Clone()
	hash := vertex.Hash()
	body, err := serialize.SerializeWithError(vertex)
	if err != nil {
		return nil, err
	}

	shares, err := cbc.balanced.codec.Encode(body)
	if err != nil {
		return nil, err
	}
	if observer, ok := cbc.observer.(component.DirectPayloadObserver); ok {
		observer.VertexSerialized(cbc.CBCId, hash, len(body), len(vertex.Proposal))
	}

	targets := make(map[int][]byte, len(shares))
	for index := range shares {
		msg := &balancedPacket{From: cbc.I, Type: CBC_PROPOSE, NodeMessageBase: *newNodeMessageBase(cbc.CBCId, hash), OECShare: &shares[index]}
		data, err := serialize.SerializeWithError(*msg)
		if err != nil {
			return nil, err
		}
		targets[index] = data
	}

	// Pin the hash for early ECHOs before body delivery.
	cbc.Lock()
	defer cbc.Unlock()
	if len(cbc.nodeHash) != 0 && !cbc.nodeHash.Equal(hash) {
		return nil, errors.New("balanced proposal: conflicting local vertex hash")
	}
	cbc.nodeHash = hash
	return targets, nil
}

func (cbc *CBCHandler) verifyBalancedMessage(msg *balancedPacket) (bool, error) {
	if msg.Type != CBC_HELP && (cbc.balanced == nil || msg.Type != CBC_PROPOSE) {
		if msg.OECShare != nil {
			return true, errors.New("OEC share is only valid in a balanced proposal or HELP")
		}
		return false, nil
	}
	if cbc.balanced == nil {
		return true, errors.New("OEC HELP requires a balanced anchor")
	}
	if msg.Node != nil || msg.Justify != nil || len(msg.SignShare) != 0 || len(msg.NodeHash) != sha256.Size {
		return true, errors.New("invalid balanced fragment message")
	}
	index := msg.From
	if msg.Type == CBC_PROPOSE {
		if msg.From != cbc.Leader {
			return true, errors.New("balanced proposal sender is not the anchor")
		}
		index = cbc.I
	}
	if msg.OECShare == nil || msg.OECShare.Number != index || !cbc.balanced.codec.ValidShare(*msg.OECShare) {
		return true, errors.New("invalid balanced fragment or replica index")
	}
	return true, nil
}

func newBalancedFragment(hash hashTools.Hash, share *balanced.OECShare) balancedFragment {
	fragment := *share
	fragment.Data = bytes.Clone(share.Data)
	return balancedFragment{hash: cloneHash(hash), share: fragment}
}

func (cbc *CBCHandler) handleBalancedPropose(msg balancedPacket) ([]*SendTuple, error) {
	cbc.Lock()
	if len(cbc.nodeHash) != 0 && !cbc.nodeHash.Equal(msg.NodeHash) {
		cbc.Unlock()
		return nil, errors.New("balanced proposal: pinned vertex hash mismatch")
	}
	state := cbc.balanced
	if state.initialHash.Equal(msg.NodeHash) {
		cbc.Unlock()
		return nil, nil
	}
	state.initialHash = cloneHash(msg.NodeHash)
	cbc.nodeHash = cloneHash(msg.NodeHash)
	cbc.addFetchCandidateLocked(msg.From)
	fragment := newBalancedFragment(msg.NodeHash, msg.OECShare)
	if !cbc.State.DataFetchingDone {
		state.fragments[cbc.I] = fragment
	}
	cbc.Unlock()

	help := &balancedPacket{From: cbc.I, Type: CBC_HELP, NodeMessageBase: *newNodeMessageBase(cbc.CBCId, msg.NodeHash), OECShare: &fragment.share}
	sends := newBroadcastSendList(serialize.Serialize(*help), cbc.N)
	completed, err := cbc.recoverBalancedVertex()
	return append(sends, completed...), err
}

func (cbc *CBCHandler) handleBalancedHelp(msg balancedPacket) ([]*SendTuple, error) {
	cbc.Lock()
	pinned := len(cbc.nodeHash) != 0
	if cbc.State.DataFetchingDone || pinned && !cbc.nodeHash.Equal(msg.NodeHash) {
		cbc.Unlock()
		return nil, nil
	}
	state := cbc.balanced
	if existing, ok := state.fragments[msg.From]; ok && (!pinned || existing.hash.Equal(cbc.nodeHash)) {
		cbc.Unlock()
		return nil, nil
	}
	state.fragments[msg.From] = newBalancedFragment(msg.NodeHash, msg.OECShare)
	cbc.addFetchCandidateLocked(msg.From)
	cbc.Unlock()

	if !pinned {
		return nil, nil
	}
	return cbc.recoverBalancedVertex()
}

func (cbc *CBCHandler) recoverBalancedVertex() ([]*SendTuple, error) {
	cbc.RLock()
	state := cbc.balanced
	if len(state.initialHash) == 0 || !state.initialHash.Equal(cbc.nodeHash) || cbc.State.FirstMessageReceived {
		cbc.RUnlock()
		return nil, nil
	}
	hash := cloneHash(cbc.nodeHash)
	if cbc.State.DataFetchingDone {
		// A fetched body still needs its original fragment for first-message credit.
		vertex := cbc.proposedNode
		cbc.RUnlock()
		return cbc.deliverBalancedOriginal(hash, vertex, 0)
	}
	if len(state.fragments) < 2*cbc.F+1 {
		cbc.RUnlock()
		return nil, nil
	}
	shares := make(map[int]balanced.OECShare, len(state.fragments))
	for sender, fragment := range state.fragments {
		if fragment.hash.Equal(hash) {
			shares[sender] = fragment.share
		}
	}
	cbc.RUnlock()
	if len(shares) < 2*cbc.F+1 {
		return nil, nil
	}

	body, ok, err := state.codec.TryDecode(shares)
	if !ok || err != nil {
		return nil, err
	}

	vertex, err := serialize.Parse[NodeMultiLeaderClownfish](body)
	if err != nil {
		return nil, fmt.Errorf("decode balanced vertex: %w", err)
	}
	return cbc.deliverBalancedOriginal(hash, vertex, len(body))
}

func (cbc *CBCHandler) deliverBalancedOriginal(hash hashTools.Hash, vertex *NodeMultiLeaderClownfish, reconstructedBytes int) ([]*SendTuple, error) {
	if vertex == nil || len(vertex.Proposal) != vertex.ProposalSize || len(vertex.ProposalHash) != sha256.Size {
		return nil, errors.New("balanced reconstruction: invalid proposal hash or length")
	}
	proposal := newCBCMessage(cbc.Leader, cbc.CBCId, CBC_PROPOSE, hash, vertex, nil, nil)
	if err := cbc.verifyMessage(proposal); err != nil {
		return nil, err
	}
	// Only a verified full vertex may occupy the proposal slot.
	sends, err := cbc.handleProposeValidated(*proposal)
	cbc.Lock()
	admitted := cbc.State.FirstMessageReceived && cbc.nodeHash.Equal(hash)
	if admitted {
		clear(cbc.balanced.fragments)
	}
	cbc.Unlock()
	return sends, err
}
