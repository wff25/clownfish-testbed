package dag

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"sync"
	"time"

	"clownfish/src/consensus/component"
	"clownfish/src/utils/hashTools"
	"clownfish/src/utils/serialize"
	thressign "clownfish/src/utils/thresSign"
)

type NodeMultiLeaderClownfishHead struct {
	StrongEdge []*NodeRef
	WeakEdge   []*NodeRef
	LeaderEdge *NodeRef
	SelfEdges  []*NodeRef
	NVC        *QCBase
}

func (n *NodeMultiLeaderClownfishHead) GetEdge() []*NodeRef {
	edges := make([]*NodeRef, 0)

	edges = append(edges, n.StrongEdge...)
	edges = append(edges, n.WeakEdge...)

	if n.LeaderEdge != nil {
		edges = append(edges, n.LeaderEdge)
	}

	edges = append(edges, n.SelfEdges...)

	return edges
}

func (n *NodeMultiLeaderClownfishHead) GetEdgeName() []string {
	edges := n.GetEdge()

	edgeNames := make([]string, 0)

	for _, nr := range edges {
		edgeNames = append(edgeNames, nr.NodeId)
	}

	return edgeNames
}

type NodeMultiLeaderClownfish struct {
	DefaultNode
	NodeMultiLeaderClownfishHead
	Proposal     []byte
	ProposalHash hashTools.Hash
	ProposalSize int
}

func newNodeMultiLeaderClownfish(
	strong []*NodeRef,
	weak []*NodeRef,
	leader *NodeRef,
	self []*NodeRef,
	nvc *QCBase,
	proposal []byte,
) *NodeMultiLeaderClownfish {
	proposalHash := hashTools.Hash(nil)
	if len(proposal) > 0 {
		proposalHash = hashTools.Sha256(proposal)
	}

	return &NodeMultiLeaderClownfish{
		NodeMultiLeaderClownfishHead: NodeMultiLeaderClownfishHead{
			StrongEdge: strong,
			WeakEdge:   weak,
			LeaderEdge: leader,
			SelfEdges:  self,
			NVC:        nvc,
		},
		Proposal:     proposal,
		ProposalHash: proposalHash,
		ProposalSize: len(proposal),
	}
}

type nodeMultiLeaderClownfishHashView struct {
	NodeMultiLeaderClownfishHead
	ProposalHash hashTools.Hash
	ProposalSize int
}

func canonicalNodeRefsForHash(refs []*NodeRef) []*NodeRef {
	if len(refs) == 0 {
		return nil
	}
	return refs
}

func canonicalNodeMultiLeaderClownfishHeadForHash(head NodeMultiLeaderClownfishHead) NodeMultiLeaderClownfishHead {
	head.StrongEdge = canonicalNodeRefsForHash(head.StrongEdge)
	head.WeakEdge = canonicalNodeRefsForHash(head.WeakEdge)
	head.SelfEdges = canonicalNodeRefsForHash(head.SelfEdges)
	return head
}

func cloneHash(hash hashTools.Hash) hashTools.Hash {
	return append(hashTools.Hash(nil), hash...)
}

func cloneQC(qc *QC) *QC {
	if qc == nil {
		return nil
	}
	return &QC{
		NodeMessageBase: NodeMessageBase{
			NodeId:   qc.NodeId,
			NodeHash: cloneHash(qc.NodeHash),
		},
		QC: append(thressign.Signature(nil), qc.QC...),
	}
}

func cloneNodeRef(ref *NodeRef) *NodeRef {
	if ref == nil {
		return nil
	}
	return &NodeRef{
		NodeId:   ref.NodeId,
		NodeHash: cloneHash(ref.NodeHash),
		Cert:     cloneQC(ref.Cert),
	}
}

func cloneNodeRefs(refs []*NodeRef) []*NodeRef {
	if len(refs) == 0 {
		return nil
	}
	cloned := make([]*NodeRef, 0, len(refs))
	for _, ref := range refs {
		cloned = append(cloned, cloneNodeRef(ref))
	}
	return cloned
}

func cloneQCBase(qc *QCBase) *QCBase {
	if qc == nil {
		return nil
	}
	return &QCBase{
		BaseBytes: append([]byte(nil), qc.BaseBytes...),
		QC:        append(thressign.Signature(nil), qc.QC...),
	}
}

func writeBytesWithLen(buf *bytes.Buffer, data []byte) {
	var lenBuf [8]byte
	binary.BigEndian.PutUint64(lenBuf[:], uint64(len(data)))
	buf.Write(lenBuf[:])
	if len(data) > 0 {
		buf.Write(data)
	}
}

func writeStringWithLen(buf *bytes.Buffer, value string) {
	writeBytesWithLen(buf, []byte(value))
}

func writeNodeRefCanonical(buf *bytes.Buffer, ref *NodeRef) {
	if ref == nil {
		buf.WriteByte(0)
		return
	}
	buf.WriteByte(1)
	writeStringWithLen(buf, ref.NodeId)
	writeBytesWithLen(buf, ref.NodeHash)
	if ref.Cert == nil {
		buf.WriteByte(0)
		return
	}
	buf.WriteByte(1)
	writeStringWithLen(buf, ref.Cert.NodeId)
	writeBytesWithLen(buf, ref.Cert.NodeHash)
	writeBytesWithLen(buf, ref.Cert.QC)
}

func writeNodeRefListCanonical(buf *bytes.Buffer, refs []*NodeRef) {
	var lenBuf [8]byte
	binary.BigEndian.PutUint64(lenBuf[:], uint64(len(refs)))
	buf.Write(lenBuf[:])
	for _, ref := range refs {
		writeNodeRefCanonical(buf, ref)
	}
}

func writeQCBaseCanonical(buf *bytes.Buffer, qc *QCBase) {
	if qc == nil {
		buf.WriteByte(0)
		return
	}
	buf.WriteByte(1)
	writeBytesWithLen(buf, qc.BaseBytes)
	writeBytesWithLen(buf, qc.QC)
}

func encodeNodeMultiLeaderClownfishHashView(n *NodeMultiLeaderClownfish) []byte {
	head := canonicalNodeMultiLeaderClownfishHeadForHash(n.NodeMultiLeaderClownfishHead)
	buf := bytes.NewBuffer(make([]byte, 0, 256))
	writeNodeRefListCanonical(buf, head.StrongEdge)
	writeNodeRefListCanonical(buf, head.WeakEdge)
	writeNodeRefCanonical(buf, head.LeaderEdge)
	writeNodeRefListCanonical(buf, head.SelfEdges)
	writeQCBaseCanonical(buf, head.NVC)
	writeBytesWithLen(buf, n.ProposalHash)
	var sizeBuf [8]byte
	binary.BigEndian.PutUint64(sizeBuf[:], uint64(n.ProposalSize))
	buf.Write(sizeBuf[:])
	return buf.Bytes()
}

func (n *NodeMultiLeaderClownfish) Clone() *NodeMultiLeaderClownfish {
	if n == nil {
		return nil
	}
	return &NodeMultiLeaderClownfish{
		NodeMultiLeaderClownfishHead: NodeMultiLeaderClownfishHead{
			StrongEdge: cloneNodeRefs(n.StrongEdge),
			WeakEdge:   cloneNodeRefs(n.WeakEdge),
			LeaderEdge: cloneNodeRef(n.LeaderEdge),
			SelfEdges:  cloneNodeRefs(n.SelfEdges),
			NVC:        cloneQCBase(n.NVC),
		},
		Proposal:     append([]byte(nil), n.Proposal...),
		ProposalHash: cloneHash(n.ProposalHash),
		ProposalSize: n.ProposalSize,
	}
}

func LoadNodeMultiLeaderClownfishFromDatabase(database component.Database, nodeHash hashTools.Hash) (*NodeMultiLeaderClownfish, error) {
	var node NodeMultiLeaderClownfish

	nodeBytes, err := database.Get(nodeHash)
	if err != nil {
		return nil, err
	}

	err = serialize.Deserialize(nodeBytes, &node)
	if err != nil {
		return nil, err
	}

	return &node, nil
}

func (n *NodeMultiLeaderClownfish) Hash() hashTools.Hash {
	if len(n.ProposalHash) == 0 && len(n.Proposal) > 0 {
		n.ProposalHash = hashTools.Sha256(n.Proposal)
	}
	if n.ProposalSize == 0 && len(n.Proposal) > 0 {
		n.ProposalSize = len(n.Proposal)
	}
	return hashTools.Sha256(encodeNodeMultiLeaderClownfishHashView(n))
}

func (n *NodeMultiLeaderClownfish) HeaderOnly() *NodeMultiLeaderClownfish {
	if len(n.ProposalHash) == 0 && len(n.Proposal) > 0 {
		n.ProposalHash = hashTools.Sha256(n.Proposal)
	}
	if n.ProposalSize == 0 && len(n.Proposal) > 0 {
		n.ProposalSize = len(n.Proposal)
	}
	return &NodeMultiLeaderClownfish{
		NodeMultiLeaderClownfishHead: NodeMultiLeaderClownfishHead{
			StrongEdge: cloneNodeRefs(n.StrongEdge),
			WeakEdge:   cloneNodeRefs(n.WeakEdge),
			LeaderEdge: cloneNodeRef(n.LeaderEdge),
			SelfEdges:  cloneNodeRefs(n.SelfEdges),
			NVC:        cloneQCBase(n.NVC),
		},
		Proposal:     nil,
		ProposalHash: cloneHash(n.ProposalHash),
		ProposalSize: n.ProposalSize,
	}
}

func (n *NodeMultiLeaderClownfish) HasInlineProposal() bool {
	return len(n.Proposal) > 0
}

func (n *NodeMultiLeaderClownfish) GetNodeRef(nodeId string, cert *QC) *NodeRef {
	return &NodeRef{
		NodeId:   nodeId,
		NodeHash: n.Hash(),
		Cert:     cloneQC(cert),
	}
}

func (n *NodeMultiLeaderClownfish) GetNodeDigest(nodeId string, cert *QC) *NodeMultiLeaderClownfishDigest {
	return &NodeMultiLeaderClownfishDigest{
		NodeMultiLeaderClownfishHead: NodeMultiLeaderClownfishHead{
			StrongEdge: cloneNodeRefs(n.StrongEdge),
			WeakEdge:   cloneNodeRefs(n.WeakEdge),
			LeaderEdge: cloneNodeRef(n.LeaderEdge),
			SelfEdges:  cloneNodeRefs(n.SelfEdges),
			NVC:        cloneQCBase(n.NVC),
		},
		NodeRef: *n.GetNodeRef(nodeId, cert),
	}
}

type NodeMultiLeaderClownfishDigest struct {
	NodeMultiLeaderClownfishHead
	NodeRef
}

type NodeRef struct {
	NodeId   string
	NodeHash hashTools.Hash
	Cert     *QC
}

func NewNodeRef(nid string, nodeHash hashTools.Hash, cert *QC) *NodeRef {
	return &NodeRef{
		NodeId:   nid,
		NodeHash: nodeHash,
		Cert:     cloneQC(cert),
	}
}

func validateNodeQCMetadata(nodeId string, nodeHash hashTools.Hash, cert *QC) error {
	if cert == nil {
		return errors.New("certified ref: missing QC")
	}
	if cert.NodeId != nodeId {
		return fmt.Errorf("certified ref: cert node id mismatch %s != %s", cert.NodeId, nodeId)
	}
	if !cert.NodeHash.Equal(nodeHash) {
		return errors.New("certified ref: cert node hash mismatch")
	}
	if len(cert.QC) == 0 {
		return errors.New("certified ref: empty QC signature")
	}
	return nil
}

func ValidateNodeQC(nodeId string, nodeHash hashTools.Hash, cert *QC, thresSign *thressign.ThresSignContext) error {
	if err := validateNodeQCMetadata(nodeId, nodeHash, cert); err != nil {
		return err
	}
	if thresSign == nil {
		return errors.New("certified ref: missing threshold signature context")
	}
	if err := thresSign.Verify(cert.MessageBaseBytes(), cert.QC); err != nil {
		return fmt.Errorf("certified ref: invalid QC signature: %w", err)
	}
	return nil
}

func ValidateNodeRef(ref *NodeRef, thresSign *thressign.ThresSignContext, certStore *VerifiedCertStore) error {
	if ref == nil {
		return errors.New("certified ref: nil ref")
	}
	if err := validateNodeQCMetadata(ref.NodeId, ref.NodeHash, ref.Cert); err != nil {
		return err
	}
	if certStore != nil && certStore.HasVerifiedQC(ref.NodeId, ref.NodeHash) {
		return nil
	}
	if err := ValidateNodeQC(ref.NodeId, ref.NodeHash, ref.Cert, thresSign); err != nil {
		return err
	}
	if certStore != nil {
		certStore.MarkVerifiedQC(ref.Cert)
	}
	return nil
}

func ValidateNodeRefNoCache(ref *NodeRef, thresSign *thressign.ThresSignContext) error {
	if ref == nil {
		return errors.New("certified ref: nil ref")
	}
	return ValidateNodeQC(ref.NodeId, ref.NodeHash, ref.Cert, thresSign)
}

func ValidateNodeRefs(refs []*NodeRef, thresSign *thressign.ThresSignContext, certStore *VerifiedCertStore) error {
	for _, ref := range refs {
		if err := ValidateNodeRef(ref, thresSign, certStore); err != nil {
			return err
		}
	}
	return nil
}

func ValidateNodeRefMetadata(ref *NodeRef) error {
	if ref == nil {
		return errors.New("reference: nil ref")
	}
	if ref.NodeId == "" {
		return errors.New("reference: missing node id")
	}
	if len(ref.NodeHash) == 0 {
		return errors.New("reference: missing node hash")
	}
	return nil
}

func ValidateNodeMultiLeaderClownfishRefs(node *NodeMultiLeaderClownfish, thresSign *thressign.ThresSignContext, certStore *VerifiedCertStore) error {
	if node == nil {
		return errors.New("certified ref: missing node")
	}
	if err := ValidateNodeRefs(node.StrongEdge, thresSign, certStore); err != nil {
		return err
	}
	if err := ValidateNodeRefs(node.WeakEdge, thresSign, certStore); err != nil {
		return err
	}
	if node.LeaderEdge != nil {
		if err := ValidateNodeRefs([]*NodeRef{node.LeaderEdge}, thresSign, certStore); err != nil {
			return err
		}
	}
	if err := ValidateNodeRefs(node.SelfEdges, thresSign, certStore); err != nil {
		return err
	}
	return nil
}

func validateNodeMultiLeaderClownfishHash(nodeHash hashTools.Hash, node *NodeMultiLeaderClownfish) (hashTools.Hash, error) {
	if node == nil {
		return nil, errors.New("node: missing node")
	}
	actualHash := node.Hash()
	if len(nodeHash) == 0 {
		return actualHash, nil
	}
	if !nodeHash.Equal(actualHash) {
		return nil, errors.New("node hash mismatch")
	}
	return nodeHash, nil
}

type FastVote struct {
	Round  int
	Source int
	Leader int
}

func NewFastVote(round int, source int, leader int) *FastVote {
	return &FastVote{
		Round:  round,
		Source: source,
		Leader: leader,
	}
}

type GraphMultiLeaderClownfish struct {
	N int

	GraphBase

	NodeDigests map[string]*NodeMultiLeaderClownfishDigest
	NodeQCs     map[string]*QC
	Node        map[string]*NodeMultiLeaderClownfish

	Votes map[int]map[int]*FastVote

	LastLeaderRound int
	LastLeader      *NodeRef
	OldVertices     []*NodeRef
	oldVertexSet    map[string]bool

	FirstMsgVote          map[string]map[string]bool
	FirstMsgSeen          map[string]bool
	FirstMsgCountByView   map[int]int
	SeenCountByView       map[int]int
	SeenNodeNamesByView   map[int][]string
	SeenNodeRefsByView    map[int][]*NodeRef
	VoteCountByViewTarget map[int]map[string]int
	voteSourcesByTarget   map[int]map[string][]uint64
	seenIndexed           map[string]bool
	voteIndexed           map[string]bool
}

func NewGraphMultiLeaderClownfish(n int, logLevel int, logger *log.Logger) *GraphMultiLeaderClownfish {
	return &GraphMultiLeaderClownfish{
		N:                     n,
		GraphBase:             *NewGraphBase(n, logLevel, logger),
		NodeDigests:           make(map[string]*NodeMultiLeaderClownfishDigest),
		NodeQCs:               make(map[string]*QC),
		Node:                  make(map[string]*NodeMultiLeaderClownfish),
		Votes:                 make(map[int]map[int]*FastVote),
		LastLeader:            nil,
		OldVertices:           make([]*NodeRef, 0),
		oldVertexSet:          make(map[string]bool),
		FirstMsgVote:          make(map[string]map[string]bool),
		FirstMsgSeen:          make(map[string]bool),
		FirstMsgCountByView:   make(map[int]int),
		SeenCountByView:       make(map[int]int),
		SeenNodeNamesByView:   make(map[int][]string),
		SeenNodeRefsByView:    make(map[int][]*NodeRef),
		VoteCountByViewTarget: make(map[int]map[string]int),
		voteSourcesByTarget:   make(map[int]map[string][]uint64),
		seenIndexed:           make(map[string]bool),
		voteIndexed:           make(map[string]bool),
	}
}

func (g *GraphMultiLeaderClownfish) indexSeenNode(name string) {
	if g.seenIndexed[name] {
		return
	}
	_, view, _, _ := ExtractName(name)
	g.seenIndexed[name] = true
	g.SeenCountByView[view]++
	g.SeenNodeNamesByView[view] = append(g.SeenNodeNamesByView[view], name)
	if digest, ok := g.NodeDigests[name]; ok {
		g.SeenNodeRefsByView[view] = append(g.SeenNodeRefsByView[view], cloneNodeRef(&digest.NodeRef))
	}
	g.indexVotes(name)
}

func (g *GraphMultiLeaderClownfish) indexVotes(name string) {
	if g.voteIndexed[name] {
		return
	}
	fmv, ok := g.FirstMsgVote[name]
	if !ok {
		return
	}
	_, view, source, err := ExtractName(name)
	if err != nil || source < 0 || source >= g.N {
		return
	}
	if _, ok := g.VoteCountByViewTarget[view]; !ok {
		g.VoteCountByViewTarget[view] = make(map[string]int)
	}
	if g.voteSourcesByTarget == nil {
		g.voteSourcesByTarget = make(map[int]map[string][]uint64)
	}
	if g.voteSourcesByTarget[view] == nil {
		g.voteSourcesByTarget[view] = make(map[string][]uint64)
	}
	for target := range fmv {
		if g.voteSourcesByTarget[view][target] == nil {
			g.voteSourcesByTarget[view][target] = make([]uint64, (g.N+63)/64)
		}
		word, mask := source/64, uint64(1)<<uint(source%64)
		if g.voteSourcesByTarget[view][target][word]&mask == 0 {
			g.voteSourcesByTarget[view][target][word] |= mask
			g.VoteCountByViewTarget[view][target]++
		}
	}
	g.voteIndexed[name] = true
}

func (g *GraphMultiLeaderClownfish) recordVoteTargets(name string, targets []string) {
	if _, ok := g.FirstMsgVote[name]; !ok {
		g.FirstMsgVote[name] = make(map[string]bool)
		for _, target := range targets {
			if target != "" {
				g.FirstMsgVote[name][target] = true
			}
		}
	}
	g.indexVotes(name)
}

func (g *GraphMultiLeaderClownfish) indexFirstMessage(name string) {
	if g.FirstMsgSeen[name] {
		return
	}
	_, view, _, _ := ExtractName(name)
	g.FirstMsgSeen[name] = true
	g.FirstMsgCountByView[view]++
}

func (g *GraphMultiLeaderClownfish) reachableFromAllEdges(starts []*NodeRef) map[string]bool {
	reachable := make(map[string]bool)
	stack := make([]string, 0, len(starts))
	for _, start := range starts {
		if start != nil {
			stack = append(stack, start.NodeId)
		}
	}
	for len(stack) > 0 {
		v := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if reachable[v] {
			continue
		}
		reachable[v] = true

		node := g.Node[v]
		if node == nil {
			continue
		}
		for _, e := range node.GetEdge() {
			stack = append(stack, e.NodeId)
		}
	}
	return reachable
}

func (g *GraphMultiLeaderClownfish) Path(from string, to string) bool {
	visited := make(map[string]bool)
	stack := []string{from}

	for len(stack) > 0 {
		v := stack[len(stack)-1]
		stack = stack[:len(stack)-1]

		if v == to {
			return true
		}

		if visited[v] {
			continue
		}

		visited[v] = true

		node := g.Node[v]
		if node == nil {
			continue
		}
		for _, e := range node.GetEdge() {
			stack = append(stack, e.NodeId)
		}
	}
	return false
}

func (g *GraphMultiLeaderClownfish) LeaderPath(from string, to string) bool {
	visited := make(map[string]bool)
	stack := []string{from}
	for len(stack) > 0 {
		v := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if v == to {
			return true
		}

		if visited[v] {
			continue
		}

		visited[v] = true

		node := g.Node[v]
		if node == nil {
			continue
		}

		for _, e := range node.StrongEdge {
			stack = append(stack, e.NodeId)
		}

		if node.LeaderEdge != nil {
			stack = append(stack, node.LeaderEdge.NodeId)
		}
	}
	return false
}

func (g *GraphMultiLeaderClownfish) AddFastVote(fv *FastVote) {
	if _, ok := g.Votes[fv.Round]; !ok {
		g.Votes[fv.Round] = make(map[int]*FastVote)
	}
	g.Votes[fv.Round][fv.Source] = fv
}

func (g *GraphMultiLeaderClownfish) CountFastVotes(round int, leader int) int {
	count := 0
	for _, fv := range g.Votes[round] {
		if fv != nil && fv.Leader == leader {
			count++
		}
	}
	return count
}

// CountCommitVotes deduplicates ordinary and fast votes under the strategy lock.
func (g *GraphMultiLeaderClownfish) CountCommitVotes(round int, target string, leader int) int {
	ordinary := g.voteSourcesByTarget[round][target]
	count := g.VoteCountByViewTarget[round][target]
	for source, fv := range g.Votes[round] {
		if source < 0 || source >= g.N || fv == nil || fv.Source != source || fv.Round != round || fv.Leader != leader {
			continue
		}
		word, mask := source/64, uint64(1)<<uint(source%64)
		if word >= len(ordinary) || ordinary[word]&mask == 0 {
			count++
		}
	}
	return count
}

func (g *GraphMultiLeaderClownfish) markReachableFrom(start *NodeRef, reachable map[string]bool) {
	if start == nil {
		return
	}
	stack := []string{start.NodeId}
	for len(stack) > 0 {
		v := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if reachable[v] {
			continue
		}
		reachable[v] = true
		node := g.Node[v]
		if node == nil {
			continue
		}
		for _, e := range node.GetEdge() {
			stack = append(stack, e.NodeId)
		}
	}
}

func (g *GraphMultiLeaderClownfish) SelectWeakEdges(v *NodeMultiLeaderClownfish, round int, limit int) []*NodeRef {
	if limit <= 0 {
		return nil
	}
	starts := make([]*NodeRef, 0, len(v.StrongEdge)+1)
	starts = append(starts, v.StrongEdge...)
	if v.LeaderEdge != nil {
		starts = append(starts, v.LeaderEdge)
	}
	reachable := g.reachableFromAllEdges(starts)
	weakEdges := make([]*NodeRef, 0, limit)
	for r := round - 2; r >= 1 && len(weakEdges) < limit; r-- {
		nodes := g.GetNodeRefPerView(r, g.N)
		for _, u := range nodes {
			if reachable[u.NodeId] {
				continue
			}
			weakEdges = append(weakEdges, u)
			g.markReachableFrom(u, reachable)
			if len(weakEdges) >= limit {
				break
			}
		}
	}
	return weakEdges
}

func (g *GraphMultiLeaderClownfish) AddOldVertex(ref *NodeRef) {
	if ref == nil || g.oldVertexSet[ref.NodeId] {
		return
	}
	g.oldVertexSet[ref.NodeId] = true
	g.OldVertices = append(g.OldVertices, cloneNodeRef(ref))
}

func (g *GraphMultiLeaderClownfish) RemoveOldVertex(name string) {
	if !g.oldVertexSet[name] {
		return
	}
	delete(g.oldVertexSet, name)
	newOld := make([]*NodeRef, 0, len(g.OldVertices))
	for _, ref := range g.OldVertices {
		if ref.NodeId != name {
			newOld = append(newOld, ref)
		}
	}
	g.OldVertices = newOld
}

func (g *GraphMultiLeaderClownfish) SetSelfEdges(v *NodeMultiLeaderClownfish) {
	v.SelfEdges = nil
	starts := make([]*NodeRef, 0, len(v.StrongEdge)+len(v.WeakEdge)+1)
	starts = append(starts, v.StrongEdge...)
	starts = append(starts, v.WeakEdge...)
	if v.LeaderEdge != nil {
		starts = append(starts, v.LeaderEdge)
	}
	reachable := g.reachableFromAllEdges(starts)
	for _, u := range g.OldVertices {
		if reachable[u.NodeId] {
			continue
		}
		v.SelfEdges = []*NodeRef{cloneNodeRef(u)}
		g.RemoveOldVertex(u.NodeId)
		return
	}
}

func (g *GraphMultiLeaderClownfish) SetLeaderEdge(v *NodeMultiLeaderClownfish) {
	if g.LastLeader != nil {
		v.LeaderEdge = cloneNodeRef(g.LastLeader)
	}
}

func (g *GraphMultiLeaderClownfish) HasEnoughNodes(view int, n int, threshold int) bool {
	return g.SeenCountByView[view] >= threshold
}

func (g *GraphMultiLeaderClownfish) HasEnoughFirstMessages(view int, threshold int) bool {
	return g.FirstMsgCountByView[view] >= threshold
}

func (g *GraphMultiLeaderClownfish) HasEnoughVoteTo(name string, view int, n int, threshold int) bool {
	return g.VoteCountByViewTarget[view][name] >= threshold
}

func (g *GraphMultiLeaderClownfish) GetFMVPerView(view int, n int) map[string]map[string]bool {
	result := make(map[string]map[string]bool)
	for _, name := range g.SeenNodeNamesByView[view] {
		if fmv, ok := g.FirstMsgVote[name]; ok {
			result[name] = fmv
		}
	}
	return result
}

func (g *GraphMultiLeaderClownfish) GetNodeRefPerView(view int, n int) []*NodeRef {
	result := make([]*NodeRef, 0, len(g.SeenNodeRefsByView[view]))
	for _, ref := range g.SeenNodeRefsByView[view] {
		result = append(result, cloneNodeRef(ref))
	}
	return result
}

func (g *GraphMultiLeaderClownfish) GetNonAnchorNodeRefPerView(view int, n int, anchor int) []*NodeRef {
	result := make([]*NodeRef, 0)
	for _, nodeRef := range g.SeenNodeRefsByView[view] {
		_, _, proposer, _ := ExtractName(nodeRef.NodeId)
		if proposer != anchor {
			result = append(result, cloneNodeRef(nodeRef))
		}
	}
	return result
}

func (g *GraphMultiLeaderClownfish) StoreNodeDigest(node *NodeMultiLeaderClownfish, nodeHash hashTools.Hash, name string, qc *QC) {
	if _, exists := g.NodeDigests[name]; !exists {
		g.NodeQCs[name] = cloneQC(qc)
		g.NodeDigests[name] = node.GetNodeDigest(name, qc)
		g.NodeDigests[name].NodeHash = nodeHash
		g.Node[name] = node
	}
}

func (g *GraphMultiLeaderClownfish) AddNodeAndItsEdge(node *NodeMultiLeaderClownfish, nodeHash hashTools.Hash, name string, qc *QC) []string {
	if _, exists := g.NodeDigests[name]; exists {
		return nil
	}
	g.StoreNodeDigest(node, nodeHash, name, qc)
	edgeNames := node.GetEdgeName()
	updated := g.AddNodeName(name, edgeNames)
	for _, updatedName := range updated {
		g.indexSeenNode(updatedName)
	}
	return updated
}

func (g *GraphMultiLeaderClownfish) AddFirstMsgVoteTargets(name string, targets []string) {
	g.indexFirstMessage(name)
	g.recordVoteTargets(name, targets)
}

type CommitAndJumpMultiLeaderClownfish struct {
	Lock       sync.RWMutex
	Graph      *GraphMultiLeaderClownfish
	NVCs       map[int]*QCBase
	SentNoVote map[int]bool
	CommitAnchorBase
	JumpCase           map[int]int
	database           component.Database
	thresSign          *thressign.ThresSignContext
	certStore          *VerifiedCertStore
	validatedRefNode   map[validationKey]struct{}
	validatedNodeQC    map[validationKey]struct{}
	leaderSelection    string
	multiLeaderCount   int
	committedPrefixLen map[int]int
	committedRound     int
	n                  int
	f                  int
	selfID             int
	logLevel           int
	log                *log.Logger
}

type validationKey struct {
	nodeID   string
	nodeHash string
}

func newValidationKey(nodeID string, nodeHash hashTools.Hash) validationKey {
	return validationKey{nodeID: nodeID, nodeHash: string(nodeHash)}
}

func NewCommitAndJumpMultiLeaderClownfish(n, f int, selfID int, database component.Database, thresSign *thressign.ThresSignContext, certStore *VerifiedCertStore, logger *log.Logger, logLevel int) *CommitAndJumpMultiLeaderClownfish {
	if certStore == nil {
		certStore = NewVerifiedCertStore()
	}
	return &CommitAndJumpMultiLeaderClownfish{
		Graph:              NewGraphMultiLeaderClownfish(n, logLevel, logger),
		NVCs:               make(map[int]*QCBase),
		SentNoVote:         make(map[int]bool),
		CommitAnchorBase:   *NewCommitAnchorBase(logLevel, logger),
		JumpCase:           make(map[int]int),
		database:           database,
		thresSign:          thresSign,
		certStore:          certStore,
		validatedRefNode:   make(map[validationKey]struct{}),
		validatedNodeQC:    make(map[validationKey]struct{}),
		leaderSelection:    component.LeaderSelectionDefault,
		multiLeaderCount:   1,
		committedPrefixLen: make(map[int]int),
		committedRound:     0,
		n:                  n,
		f:                  f,
		selfID:             selfID,
		logLevel:           logLevel,
		log:                logger,
	}
}

func (c *CommitAndJumpMultiLeaderClownfish) SetLeaderSelectionMode(mode string) {
	c.Lock.Lock()
	defer c.Lock.Unlock()
	c.leaderSelection = component.NormalizeLeaderSelectionMode(mode)
}

func (c *CommitAndJumpMultiLeaderClownfish) SetMultiLeaderCount(count int) {
	c.Lock.Lock()
	defer c.Lock.Unlock()
	c.multiLeaderCount = count
}

func (c *CommitAndJumpMultiLeaderClownfish) GetLeaders(view int) []int {
	c.Lock.RLock()
	defer c.Lock.RUnlock()
	return c.getLeadersLocked(view)
}

func (c *CommitAndJumpMultiLeaderClownfish) getLeadersLocked(view int) []int {
	return orderedLeadersForView(view, c.n, c.multiLeaderCount, c.leaderSelection)
}

func (c *CommitAndJumpMultiLeaderClownfish) GetMainLeader(view int) int {
	return c.GetAnchor(view)
}

func (c *CommitAndJumpMultiLeaderClownfish) IsLeader(view int, proposer int) bool {
	c.Lock.RLock()
	defer c.Lock.RUnlock()
	return c.isLeaderLocked(view, proposer)
}

func (c *CommitAndJumpMultiLeaderClownfish) isLeaderLocked(view int, proposer int) bool {
	return c.leaderIndexLocked(view, proposer) >= 0
}

func (c *CommitAndJumpMultiLeaderClownfish) LeaderIndex(view int, proposer int) int {
	c.Lock.RLock()
	defer c.Lock.RUnlock()
	return c.leaderIndexLocked(view, proposer)
}

func (c *CommitAndJumpMultiLeaderClownfish) leaderIndexLocked(view int, proposer int) int {
	for idx, leader := range c.getLeadersLocked(view) {
		if leader == proposer {
			return idx
		}
	}
	return -1
}

func (c *CommitAndJumpMultiLeaderClownfish) hasAllLeadersLocked(view int) bool {
	for _, leader := range c.getLeadersLocked(view) {
		if !c.Graph.SeeHistory[GetCBCName(view, leader)] {
			return false
		}
	}
	return true
}

func (c *CommitAndJumpMultiLeaderClownfish) hasMainLeaderLocked(view int) bool {
	return c.Graph.SeeHistory[GetCBCName(view, c.GetAnchor(view))]
}

func (c *CommitAndJumpMultiLeaderClownfish) HasMainLeader(view int) bool {
	c.Lock.RLock()
	defer c.Lock.RUnlock()
	return c.hasMainLeaderLocked(view)
}

func (c *CommitAndJumpMultiLeaderClownfish) leaderRankGreaterLocked(name string, current *NodeRef) bool {
	_, view, proposer, _ := ExtractName(name)
	idx := c.leaderIndexLocked(view, proposer)
	if idx < 0 {
		return false
	}
	if current == nil {
		return true
	}
	_, curView, curProposer, _ := ExtractName(current.NodeId)
	curIdx := c.leaderIndexLocked(curView, curProposer)
	if curIdx < 0 {
		return true
	}
	if view != curView {
		return view > curView
	}
	return idx > curIdx
}

func (c *CommitAndJumpMultiLeaderClownfish) voteTargetsForNodeLocked(node *NodeMultiLeaderClownfish) []string {
	targetSet := make(map[string]bool)
	for _, edge := range node.StrongEdge {
		if edge != nil && edge.NodeId != "" {
			targetSet[edge.NodeId] = true
		}
	}
	if node.LeaderEdge != nil {
		_, leaderView, leaderProposer, _ := ExtractName(node.LeaderEdge.NodeId)
		leaderIdx := c.leaderIndexLocked(leaderView, leaderProposer)
		if leaderIdx >= 0 {
			leaders := c.getLeadersLocked(leaderView)
			for i := 0; i <= leaderIdx && i < len(leaders); i++ {
				targetSet[GetCBCName(leaderView, leaders[i])] = true
			}
		}
	}
	targets := make([]string, 0, len(targetSet))
	for target := range targetSet {
		targets = append(targets, target)
	}
	return targets
}

func (c *CommitAndJumpMultiLeaderClownfish) AddNode(name string, nodeHash hashTools.Hash, node *NodeMultiLeaderClownfish, qc *QC) ([]string, error) {
	c.Lock.Lock()
	defer c.Lock.Unlock()
	if node == nil {
		var err error
		node, err = LoadNodeMultiLeaderClownfishFromDatabase(c.database, nodeHash)
		if err != nil {
			log.Println(err)
			return nil, err
		}
	}
	var err error
	nodeHash, err = validateNodeMultiLeaderClownfishHash(nodeHash, node)
	if err != nil {
		return nil, err
	}
	key := newValidationKey(name, nodeHash)

	if _, ok := c.validatedNodeQC[key]; !ok {
		if err := ValidateNodeQC(name, nodeHash, qc, c.thresSign); err != nil {
			return nil, err
		}
		c.certStore.MarkVerifiedQC(qc)
		c.validatedNodeQC[key] = struct{}{}
	}
	if _, ok := c.validatedRefNode[key]; !ok {
		if err := ValidateNodeMultiLeaderClownfishRefs(node, c.thresSign, c.certStore); err != nil {
			return nil, err
		}
		c.validatedRefNode[key] = struct{}{}
	}

	if !c.Graph.voteIndexed[name] {
		c.Graph.recordVoteTargets(name, c.voteTargetsForNodeLocked(node))
	}

	updated := c.Graph.AddNodeAndItsEdge(node, nodeHash, name, qc)
	for _, updatedName := range updated {
		_, updatedView, updatedProposer, _ := ExtractName(updatedName)
		if updatedView >= c.Graph.LastLeaderRound && !c.SentNoVote[updatedView] && c.leaderRankGreaterLocked(updatedName, c.Graph.LastLeader) {
			if digest, ok := c.Graph.NodeDigests[updatedName]; ok {
				c.Graph.LastLeaderRound = updatedView
				c.Graph.LastLeader = NewNodeRef(updatedName, digest.NodeHash, c.Graph.NodeQCs[updatedName])
			}
		}
		if updatedProposer != c.selfID || c.CommittedNode[updatedName] {
			continue
		}
		if ref, ok := c.Graph.NodeDigests[updatedName]; ok {
			c.Graph.AddOldVertex(&ref.NodeRef)
		}
	}
	return updated, nil
}

func (c *CommitAndJumpMultiLeaderClownfish) AddFirstMsgVote(name string, nodeHash hashTools.Hash, node *NodeMultiLeaderClownfish) error {
	c.Lock.Lock()
	defer c.Lock.Unlock()
	if node == nil {
		var err error
		node, err = LoadNodeMultiLeaderClownfishFromDatabase(c.database, nodeHash)
		if err != nil {
			log.Println(err)
			return err
		}
		if c.logLevel > 2 {
			c.log.Println("[INFO] AddFirstMsgVote", node.Hash().String(), nodeHash.String())
			c.log.Println("[INFO] AddFirstMsgVote", name, len(node.StrongEdge), c.Graph.FirstMsgVote[name])
		}
	}
	var err error
	nodeHash, err = validateNodeMultiLeaderClownfishHash(nodeHash, node)
	if err != nil {
		return err
	}
	key := newValidationKey(name, nodeHash)
	if _, ok := c.validatedRefNode[key]; !ok {
		if err := ValidateNodeMultiLeaderClownfishRefs(node, c.thresSign, c.certStore); err != nil {
			return err
		}
		c.validatedRefNode[key] = struct{}{}
	}
	c.Graph.AddFirstMsgVoteTargets(name, c.voteTargetsForNodeLocked(node))
	return nil
}

func (c *CommitAndJumpMultiLeaderClownfish) MarkNoVoteSent(view int) {
	c.Lock.Lock()
	defer c.Lock.Unlock()
	c.markNoVoteSentLocked(view)
}

func (c *CommitAndJumpMultiLeaderClownfish) tryMarkNoVoteSent(view int) bool {
	c.Lock.Lock()
	defer c.Lock.Unlock()
	if c.SentNoVote[view] || c.NVCs[view] != nil || c.Graph.SeeHistory[GetCBCName(view, c.GetAnchor(view))] {
		return false
	}
	c.markNoVoteSentLocked(view)
	return true
}

func (c *CommitAndJumpMultiLeaderClownfish) markNoVoteSentLocked(view int) {
	c.SentNoVote[view] = true
	if c.Graph.LastLeader != nil {
		_, lastView, _, _ := ExtractName(c.Graph.LastLeader.NodeId)
		if lastView == view {
			c.Graph.LastLeader = nil
		}
	}
}

func (c *CommitAndJumpMultiLeaderClownfish) AddNVC(view int, nvc *QCBase) {
	c.Lock.Lock()
	defer c.Lock.Unlock()
	c.NVCs[view] = nvc
}

// resolveFastVote returns false while waiting for the main leader.
func (c *CommitAndJumpMultiLeaderClownfish) resolveFastVote(voteRound int, deadline time.Time, send func(int)) bool {
	c.Lock.RLock()
	defer c.Lock.RUnlock()
	leaderRound := voteRound - 1
	if !time.Now().Before(deadline) || c.SentNoVote[leaderRound] || c.NVCs[leaderRound] != nil {
		return true
	}
	leader := c.GetMainLeader(leaderRound)
	if !c.Graph.SeeHistory[GetCBCName(leaderRound, leader)] {
		return false
	}
	send(leader)
	return true
}

func (c *CommitAndJumpMultiLeaderClownfish) AddFastVote(fv *FastVote) {
	c.Lock.Lock()
	defer c.Lock.Unlock()
	c.Graph.AddFastVote(fv)
}

func (c *CommitAndJumpMultiLeaderClownfish) HasSeenCBC(name string) bool {
	c.Lock.RLock()
	defer c.Lock.RUnlock()
	return c.Graph.SeeHistory[name]
}

func (c *CommitAndJumpMultiLeaderClownfish) HasNVC(view int) bool {
	c.Lock.RLock()
	defer c.Lock.RUnlock()
	return c.NVCs[view] != nil
}

func (c *CommitAndJumpMultiLeaderClownfish) HasEnoughDeliveredNodes(view int, threshold int) bool {
	c.Lock.RLock()
	defer c.Lock.RUnlock()
	return c.Graph.HasEnoughNodes(view, c.n, threshold)
}

func (c *CommitAndJumpMultiLeaderClownfish) leaderEdgeBeforeLocked(view int) *NodeRef {
	if ref := c.Graph.LastLeader; ref != nil {
		_, round, _, _ := ExtractName(ref.NodeId)
		if round < view && round == c.Graph.LastLeaderRound {
			return cloneNodeRef(ref)
		}
	}
	for round := min(view-1, c.Graph.LastLeaderRound); round > 0; round-- {
		if c.SentNoVote[round] {
			continue
		}
		leaders := c.getLeadersLocked(round)
		for i := len(leaders) - 1; i >= 0; i-- {
			name := GetCBCName(round, leaders[i])
			if digest := c.Graph.NodeDigests[name]; digest != nil && c.Graph.SeeHistory[name] {
				return cloneNodeRef(&digest.NodeRef)
			}
		}
	}
	return nil
}

func (c *CommitAndJumpMultiLeaderClownfish) BuildNode(view int, selfId int, proposal []byte) *NodeMultiLeaderClownfish {
	c.Lock.Lock()
	defer c.Lock.Unlock()

	anchor := c.GetAnchor(view)
	strongEdges := make([]*NodeRef, 0)
	if selfId == anchor {
		strongEdges = c.Graph.GetNodeRefPerView(view-1, c.n)
	}

	node := newNodeMultiLeaderClownfish(
		strongEdges,
		nil,
		c.leaderEdgeBeforeLocked(view),
		nil,
		nil,
		proposal,
	)

	if selfId == anchor {
		if _, ok := c.Graph.NodeDigests[GetCBCName(view-1, c.GetAnchor(view-1))]; !ok {
			node.NVC = c.NVCs[view-1]
		}
		node.WeakEdge = c.Graph.SelectWeakEdges(node, view, c.f)
	}
	c.Graph.SetSelfEdges(node)

	return node
}

func (c *CommitAndJumpMultiLeaderClownfish) highestKnownRoundLocked() int {
	maxRound := 1
	for view := range c.Graph.SeenCountByView {
		if view > maxRound {
			maxRound = view
		}
	}
	for view := range c.Graph.FirstMsgCountByView {
		if view > maxRound {
			maxRound = view
		}
	}
	for view := range c.NVCs {
		if view > maxRound {
			maxRound = view
		}
	}
	return maxRound
}

func (c *CommitAndJumpMultiLeaderClownfish) CanAdvance(curState *MultiLeaderClownfishState) (bool, *MultiLeaderClownfishState, int, int) {
	c.Lock.RLock()
	defer c.Lock.RUnlock()
	targetRound := curState.view
	maxRound := c.highestKnownRoundLocked()
	for r := curState.view; r <= maxRound; r++ {
		hasAllLeaders := c.hasAllLeadersLocked(r)
		hasNVC := c.NVCs[r] != nil
		if !(hasAllLeaders || hasNVC) {
			continue
		}
		if c.Graph.HasEnoughNodes(r, c.n, c.n-c.f) && r+1 > targetRound {
			targetRound = r + 1
		}
	}
	if targetRound <= curState.view {
		return false, nil, 0, 0
	}
	skipStart, skipEnd := 0, 0
	if targetRound > curState.view+1 {
		skipStart = curState.view + 1
		skipEnd = targetRound - 1
	}
	return true, NewMultiLeaderClownfishState(targetRound, CL_PROPOSE), skipStart, skipEnd
}

func (c *CommitAndJumpMultiLeaderClownfish) CanCommit(view int) (bool, string) {
	prefix := c.CanCommitLeaders(view)
	if len(prefix) == 0 {
		return false, GetCBCName(view, c.GetAnchor(view))
	}
	return true, prefix[0]
}

func (c *CommitAndJumpMultiLeaderClownfish) CanCommitLeaders(view int) []string {
	c.Lock.RLock()
	defer c.Lock.RUnlock()
	leaders := c.getLeadersLocked(view)
	committedLen := c.committedPrefixLen[view]
	if committedLen >= len(leaders) {
		return nil
	}
	prefix := make([]string, 0, len(leaders))
	for _, leader := range leaders {
		leaderName := GetCBCName(view, leader)
		if !c.Graph.SeeHistory[leaderName] {
			break
		}
		votes := c.Graph.CountCommitVotes(view+1, leaderName, leader)
		if votes < c.n-c.f {
			break
		}
		prefix = append(prefix, leaderName)
	}
	if len(prefix) <= committedLen {
		return nil
	}
	return prefix
}

func (c *CommitAndJumpMultiLeaderClownfish) GetAnchor(view int) int {
	a := LeaderForView(view, c.n, c.leaderSelection)
	return a
}

func (c *CommitAndJumpMultiLeaderClownfish) GetNodeHead(view int, selfId int) ([]*NodeRef, []*NodeRef, *QCBase) {
	c.Lock.RLock()
	defer c.Lock.RUnlock()
	anchor := c.GetAnchor(view)
	strongEdges := make([]*NodeRef, 0)
	if selfId == anchor {
		strongEdges = c.Graph.GetNodeRefPerView(view-1, c.n)
	}
	nvc := c.NVCs[view-1]
	return strongEdges, nil, nvc
}

func (c *CommitAndJumpMultiLeaderClownfish) PrintGraph() map[string]map[string]bool {
	c.Lock.RLock()
	defer c.Lock.RUnlock()
	return c.Graph.AdjList
}

func (c *CommitAndJumpMultiLeaderClownfish) leaderPathLeaderPrefixLocked(from string, view int) []string {
	prefix := make([]string, 0)
	for _, leader := range c.getLeadersLocked(view) {
		leaderName := GetCBCName(view, leader)
		if !c.Graph.SeeHistory[leaderName] {
			break
		}
		if !c.Graph.LeaderPath(from, leaderName) {
			break
		}
		prefix = append(prefix, leaderName)
	}
	return prefix
}

func (c *CommitAndJumpMultiLeaderClownfish) deliverLeaderGroupsLocked(groups [][]string, proposal component.Proposal) {
	for i := len(groups) - 1; i >= 0; i-- {
		for _, name := range groups[i] {
			toCommit := c.AddAndGetToCommit(name, &c.Graph.GraphBase)
			for _, name := range toCommit {
				node, ok := c.Graph.Node[name]
				if !ok {
					log.Println("node not found in graph", name)
					nodeHash := c.Graph.NodeDigests[name].NodeHash
					var err error
					node, err = LoadNodeMultiLeaderClownfishFromDatabase(c.database, nodeHash)
					if err != nil {
						log.Println("database err", err)
					}
				}
				_, _, proposer, _ := ExtractName(name)
				if proposer == c.selfID {
					c.Graph.RemoveOldVertex(name)
				}
				c.log.Println("[INFO] commit", name)
				_, view, _, _ := ExtractName(name)
				go component.CommitProposalWithInfo(proposal, node.Proposal, view)
			}
		}
	}
}

func (c *CommitAndJumpMultiLeaderClownfish) CommitLeaderPrefix(cls []string, proposal component.Proposal) {
	c.Lock.Lock()
	defer c.Lock.Unlock()
	if len(cls) == 0 {
		return
	}
	_, view, _, _ := ExtractName(cls[0])
	committedLen := c.committedPrefixLen[view]
	if len(cls) <= committedLen {
		return
	}
	newDirectGroup := append([]string(nil), cls[committedLen:]...)
	c.committedPrefixLen[view] = len(cls)
	if committedLen > 0 {
		c.deliverLeaderGroupsLocked([][]string{newDirectGroup}, proposal)
		return
	}

	leaderStack := make([][]string, 0)
	leaderStack = append(leaderStack, append([]string(nil), cls...))
	vPrime := cls[0]
	for r := view - 1; r > c.committedRound; r-- {
		cmv := c.leaderPathLeaderPrefixLocked(vPrime, r)
		if len(cmv) == 0 {
			break
		}
		prevLen := c.committedPrefixLen[r]
		if len(cmv) > prevLen {
			c.committedPrefixLen[r] = len(cmv)
			leaderStack = append(leaderStack, append([]string(nil), cmv[prevLen:]...))
		}
		vPrime = cmv[0]
	}
	if view > c.committedRound {
		c.committedRound = view
	}
	c.deliverLeaderGroupsLocked(leaderStack, proposal)
}

func (c *CommitAndJumpMultiLeaderClownfish) CommitAnchor(name string, proposal component.Proposal) {
	c.CommitLeaderPrefix([]string{name}, proposal)
}
