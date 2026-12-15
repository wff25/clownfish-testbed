package dag

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"sync"
	"time"

	"clownfish/src/byzantine"
	"clownfish/src/consensus/component"
	"clownfish/src/utils/hashTools"
	"clownfish/src/utils/serialize"
	thressign "clownfish/src/utils/thresSign"
)

type NodeClownfishHead struct {
	StrongEdge  []*NodeRef
	WeakEdge    []*NodeRef
	LeaderEdge  *NodeRef
	SelfEdges   []*NodeRef
	RandomEdges []*NodeRef
	NVC         *QCBase
	TC          *QCBase
}

func (n *NodeClownfishHead) GetEdge() []*NodeRef {
	edges := make([]*NodeRef, 0)

	edges = append(edges, n.StrongEdge...)
	edges = append(edges, n.WeakEdge...)

	if n.LeaderEdge != nil {
		edges = append(edges, n.LeaderEdge)
	}

	edges = append(edges, n.SelfEdges...)
	edges = append(edges, n.RandomEdges...)

	return edges
}

func (n *NodeClownfishHead) GetEdgeName() []string {
	edges := n.GetEdge()

	edgeNames := make([]string, 0)

	for _, nr := range edges {
		edgeNames = append(edgeNames, nr.NodeId)
	}

	return edgeNames
}

type NodeClownfish struct {
	DefaultNode
	NodeClownfishHead
	Proposal     []byte
	ProposalHash hashTools.Hash
	ProposalSize int
	// Local only.
	targetedSelectionReason string
	dataEdgeSelection       dataEdgeSelectionStats
}

func newNodeClownfish(
	strong []*NodeRef,
	weak []*NodeRef,
	leader *NodeRef,
	self []*NodeRef,
	nvc *QCBase,
	proposal []byte,
) *NodeClownfish {
	proposalHash := hashTools.Hash(nil)
	if len(proposal) > 0 {
		proposalHash = hashTools.Sha256(proposal)
	}

	return &NodeClownfish{
		NodeClownfishHead: NodeClownfishHead{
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

type nodeClownfishHashView struct {
	NodeClownfishHead
	ProposalHash hashTools.Hash
	ProposalSize int
}

func canonicalNodeRefsForHash(refs []*NodeRef) []*NodeRef {
	if len(refs) == 0 {
		return nil
	}
	return refs
}

func canonicalNodeClownfishHeadForHash(head NodeClownfishHead) NodeClownfishHead {
	head.StrongEdge = canonicalNodeRefsForHash(head.StrongEdge)
	head.WeakEdge = canonicalNodeRefsForHash(head.WeakEdge)
	head.SelfEdges = canonicalNodeRefsForHash(head.SelfEdges)
	head.RandomEdges = canonicalNodeRefsForHash(head.RandomEdges)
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
		NodeMessageBase: NodeMessageBase{NodeId: qc.NodeId, NodeHash: cloneHash(qc.NodeHash)},
		QC:              append(thressign.Signature(nil), qc.QC...),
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

func encodeNodeClownfishHashView(n *NodeClownfish) []byte {
	head := canonicalNodeClownfishHeadForHash(n.NodeClownfishHead)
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
	// Omit empty random edges to preserve the vertex hash.
	if len(head.RandomEdges) > 0 {
		writeStringWithLen(buf, "Clownfish/RandomData/v1")
		writeNodeRefListCanonical(buf, head.RandomEdges)
	}
	// Nil TC preserves the ordinary Clownfish canonical bytes.
	if head.TC != nil {
		writeStringWithLen(buf, "Clownfish+TC")
		writeQCBaseCanonical(buf, head.TC)
	}
	return buf.Bytes()
}

func (n *NodeClownfish) Clone() *NodeClownfish {
	if n == nil {
		return nil
	}
	return &NodeClownfish{
		NodeClownfishHead: NodeClownfishHead{
			StrongEdge:  cloneNodeRefs(n.StrongEdge),
			WeakEdge:    cloneNodeRefs(n.WeakEdge),
			LeaderEdge:  cloneNodeRef(n.LeaderEdge),
			SelfEdges:   cloneNodeRefs(n.SelfEdges),
			RandomEdges: cloneNodeRefs(n.RandomEdges),
			NVC:         cloneQCBase(n.NVC),
			TC:          cloneQCBase(n.TC),
		},
		Proposal:                append([]byte(nil), n.Proposal...),
		ProposalHash:            cloneHash(n.ProposalHash),
		ProposalSize:            n.ProposalSize,
		targetedSelectionReason: n.targetedSelectionReason,
	}
}

func LoadNodeClownfishFromDatabase(database component.Database, nodeHash hashTools.Hash) (*NodeClownfish, error) {
	var node NodeClownfish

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

func (n *NodeClownfish) Hash() hashTools.Hash {
	if len(n.ProposalHash) == 0 && len(n.Proposal) > 0 {
		n.ProposalHash = hashTools.Sha256(n.Proposal)
	}
	if n.ProposalSize == 0 && len(n.Proposal) > 0 {
		n.ProposalSize = len(n.Proposal)
	}
	return hashTools.Sha256(encodeNodeClownfishHashView(n))
}

func (n *NodeClownfish) HeaderOnly() *NodeClownfish {
	if len(n.ProposalHash) == 0 && len(n.Proposal) > 0 {
		n.ProposalHash = hashTools.Sha256(n.Proposal)
	}
	if n.ProposalSize == 0 && len(n.Proposal) > 0 {
		n.ProposalSize = len(n.Proposal)
	}
	return &NodeClownfish{
		NodeClownfishHead: NodeClownfishHead{
			StrongEdge:  cloneNodeRefs(n.StrongEdge),
			WeakEdge:    cloneNodeRefs(n.WeakEdge),
			LeaderEdge:  cloneNodeRef(n.LeaderEdge),
			SelfEdges:   cloneNodeRefs(n.SelfEdges),
			RandomEdges: cloneNodeRefs(n.RandomEdges),
			NVC:         cloneQCBase(n.NVC),
			TC:          cloneQCBase(n.TC),
		},
		Proposal:     nil,
		ProposalHash: cloneHash(n.ProposalHash),
		ProposalSize: n.ProposalSize,
	}
}

func (n *NodeClownfish) HasInlineProposal() bool {
	return len(n.Proposal) > 0
}

func (n *NodeClownfish) GetNodeRef(nodeId string, cert *QC) *NodeRef {
	return &NodeRef{
		NodeId:   nodeId,
		NodeHash: n.Hash(),
		Cert:     cloneQC(cert),
	}
}

func (n *NodeClownfish) GetNodeDigest(nodeId string, cert *QC) *NodeClownfishDigest {
	return &NodeClownfishDigest{
		NodeClownfishHead: NodeClownfishHead{
			StrongEdge:  cloneNodeRefs(n.StrongEdge),
			WeakEdge:    cloneNodeRefs(n.WeakEdge),
			LeaderEdge:  cloneNodeRef(n.LeaderEdge),
			SelfEdges:   cloneNodeRefs(n.SelfEdges),
			RandomEdges: cloneNodeRefs(n.RandomEdges),
			NVC:         cloneQCBase(n.NVC),
			TC:          cloneQCBase(n.TC),
		},
		NodeRef: *n.GetNodeRef(nodeId, cert),
	}
}

type NodeClownfishDigest struct {
	NodeClownfishHead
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
	if err := validateNodeQCScope(cert, thresSign); err != nil {
		return err
	}
	if err := validateNodeQCMetadata(nodeId, nodeHash, cert); err != nil {
		return err
	}
	if thresSign == nil {
		return errors.New("certified ref: missing threshold signature context")
	}
	if err := thresSign.VerifyFor(CBCDomain, cert.MessageBaseBytes(), cert.QC); err != nil {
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
	if err := validateNodeQCScope(ref.Cert, thresSign); err != nil {
		return err
	}
	if err := certStore.bindContext(thresSign); err != nil {
		return err
	}
	if old, ok := certStore.GetVerifiedInstance(ref.NodeId); ok && !old.NodeHash.Equal(ref.NodeHash) {
		return errors.New("certified ref: conflicting certified instance")
	}
	if trusted, ok := certStore.GetVerifiedQC(ref.NodeId, ref.NodeHash); ok && bytes.Equal(trusted.QC, ref.Cert.QC) {
		// Only exact authenticated bytes in the bound context are reusable.
		certStore.installReference(trusted)
		return nil
	}
	err := ValidateNodeQC(ref.NodeId, ref.NodeHash, ref.Cert, thresSign)
	if err != nil {
		return err
	}
	if certStore != nil {
		certStore.MarkVerifiedQC(ref.Cert)
		certStore.installReference(ref.Cert)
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

func ValidateNodeClownfishRefs(node *NodeClownfish, thresSign *thressign.ThresSignContext, certStore *VerifiedCertStore) error {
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
	if err := ValidateNodeRefs(node.RandomEdges, thresSign, certStore); err != nil {
		return err
	}
	return nil
}

func validateNodeClownfishHash(nodeHash hashTools.Hash, node *NodeClownfish) (hashTools.Hash, error) {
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

type GraphClownfish struct {
	N int

	GraphBase

	NodeDigests map[string]*NodeClownfishDigest
	NodeQCs     map[string]*QC
	Node        map[string]*NodeClownfish

	LastLeaderRound int // Survives NoVote pointer resets.
	LastLeader      *NodeRef
	OldVertices     []*NodeRef
	oldVertexSet    map[string]bool

	FirstMsgSeen        map[string]bool
	FirstMsgCountByView map[int]int
	SeenCountByView     map[int]int
	SeenNodeNamesByView map[int][]string
	SeenNodeRefsByView  map[int][]*NodeRef
	votes               component.LeaderVotes
	leaderSelection     string
	anchorNames         map[int]string
	seenIndexed         map[string]bool
	voteIndexed         map[string]bool
	oldestAvailable     component.OldestCandidates
	oldestSelf          component.OldestCandidates
	edgeAvailable       map[string]bool
	edgeOrdered         map[string]bool
	weakSelfChildren    map[string]map[string]struct{}
	weakCoverageOwner   *NodeClownfish
	weakCoverage        *dataEdgeCoverage
	LastWeakSelection   component.EdgeSelectionWork
	LastSelfSelection   component.EdgeSelectionWork
}

func NewGraphClownfish(n int, logLevel int, logger *log.Logger) *GraphClownfish {
	return &GraphClownfish{
		N:                   n,
		GraphBase:           *NewGraphBase(n, logLevel, logger),
		NodeDigests:         make(map[string]*NodeClownfishDigest),
		NodeQCs:             make(map[string]*QC),
		Node:                make(map[string]*NodeClownfish),
		LastLeader:          nil,
		OldVertices:         make([]*NodeRef, 0),
		oldVertexSet:        make(map[string]bool),
		FirstMsgSeen:        make(map[string]bool),
		FirstMsgCountByView: make(map[int]int),
		SeenCountByView:     make(map[int]int),
		SeenNodeNamesByView: make(map[int][]string),
		SeenNodeRefsByView:  make(map[int][]*NodeRef),
		seenIndexed:         make(map[string]bool),
		voteIndexed:         make(map[string]bool),
		votes:               component.NewLeaderVotes(n),
		leaderSelection:     component.LeaderSelectionDefault,
		anchorNames:         make(map[int]string),
		edgeAvailable:       make(map[string]bool),
		edgeOrdered:         make(map[string]bool),
	}
}

func (g *GraphClownfish) indexSeenNode(name string) {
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
}

// anchorName is only called on the graph's write path.
func (g *GraphClownfish) anchorName(round int) string {
	if name := g.anchorNames[round]; name != "" {
		return name
	}
	name := GetCBCName(round, LeaderForView(round, g.N, g.leaderSelection))
	g.anchorNames[round] = name
	return name
}

func (g *GraphClownfish) OrdinaryVoteCount(round int, target string) int {
	return g.votes.Counts(round, target).Ordinary
}

func (g *GraphClownfish) indexFirstMessage(name string) {
	if g.FirstMsgSeen[name] {
		return
	}
	_, view, _, _ := ExtractName(name)
	g.FirstMsgSeen[name] = true
	g.FirstMsgCountByView[view]++
}

func (g *GraphClownfish) Path(from string, to string) bool {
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

func (g *GraphClownfish) LeaderPath(from string, to string) bool {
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

func (g *GraphClownfish) AddFastVote(fv *FastVote) component.LeaderVoteChange {
	if fv == nil || fv.Round < 2 || fv.Source < 0 || fv.Source >= g.N {
		return component.LeaderVoteChange{}
	}
	target := GetCBCName(fv.Round-1, fv.Leader)
	if target != g.anchorName(fv.Round-1) {
		return component.LeaderVoteChange{}
	}
	change := g.votes.RecordFast(fv.Round, target, fv.Source)
	return change
}

func (g *GraphClownfish) CountFastVotes(round int, leader int) int {
	return g.votes.Counts(round, GetCBCName(round-1, leader)).Fast
}

func (g *GraphClownfish) SelectWeakEdges(v *NodeClownfish, round int, limit int) []*NodeRef {
	return g.selectWeakEdges(v, round, limit, byzantine.Config{}, -1)
}

// Skipped targets leave the weak-edge budget intact.
func (g *GraphClownfish) selectWeakEdges(v *NodeClownfish, round int, limit int, censorship byzantine.Config, proposer int) []*NodeRef {
	g.LastWeakSelection = component.EdgeSelectionWork{}
	g.weakCoverageOwner, g.weakCoverage = nil, nil
	if limit <= 0 || !g.oldestAvailable.HasThrough(round-2) {
		return nil
	}
	coverage := &dataEdgeCoverage{visited: make(map[string]bool)}
	g.coverDataEdges(v.StrongEdge, coverage)
	if v.LeaderEdge != nil {
		g.coverDataEdges([]*NodeRef{v.LeaderEdge}, coverage)
	}
	weakEdges := make([]*NodeRef, 0, limit)
	selfHeads := make(map[string]string)
	g.oldestAvailable.Range(round-2, func(candidate component.OldestCandidate) bool {
		coverage.work.Candidates++
		if censorship.Enabled && censorship.IsByzantine(proposer) && censorship.IsTarget(candidate.Source) {
			return true
		}
		if !coverage.visited[candidate.Name] {
			// Follow the oldest missing history to its newest eligible carrier.
			head := g.newestWeakSelfHead(candidate.Name, round-2, selfHeads, &coverage.work)
			ref := cloneNodeRef(&g.NodeDigests[head].NodeRef)
			weakEdges = append(weakEdges, ref)
			if len(weakEdges) == limit {
				return false
			}
			g.coverDataEdges([]*NodeRef{ref}, coverage)
		}
		return true
	})
	g.LastWeakSelection = coverage.work
	g.weakCoverageOwner, g.weakCoverage = v, coverage
	return weakEdges
}

type dataEdgeCoverage struct {
	visited map[string]bool
	stack   []*NodeRef
	work    component.EdgeSelectionWork
}

// Only data traversal may stop at ordered vertices.
func (g *GraphClownfish) coverDataEdges(refs []*NodeRef, coverage *dataEdgeCoverage) {
	coverage.stack = append(coverage.stack, refs...)
	for len(coverage.stack) > 0 {
		i := len(coverage.stack) - 1
		ref := coverage.stack[i]
		coverage.stack = coverage.stack[:i]
		if ref == nil {
			continue
		}
		if coverage.visited[ref.NodeId] {
			continue
		}
		digest := g.NodeDigests[ref.NodeId]
		if digest == nil || !bytes.Equal(digest.NodeHash, ref.NodeHash) {
			continue
		}
		// Verify the hash before marking a name as covered.
		coverage.visited[ref.NodeId] = true
		coverage.work.Nodes++
		if g.edgeOrdered[ref.NodeId] || !g.edgeAvailable[ref.NodeId] {
			continue
		}
		if node := g.Node[ref.NodeId]; node != nil {
			coverage.work.Edges += uint64(len(node.StrongEdge) + len(node.WeakEdge) + len(node.SelfEdges) + len(node.RandomEdges))
			coverage.stack = append(coverage.stack, node.StrongEdge...)
			coverage.stack = append(coverage.stack, node.WeakEdge...)
			coverage.stack = append(coverage.stack, node.SelfEdges...)
			coverage.stack = append(coverage.stack, node.RandomEdges...)
			if node.LeaderEdge != nil {
				coverage.work.Edges++
				coverage.stack = append(coverage.stack, node.LeaderEdge)
			}
		}
	}
}

// Called only after original authenticated full-body/ancestry admission.
func (g *GraphClownfish) indexEdgeAvailable(name string) {
	if g.edgeAvailable[name] || g.edgeOrdered[name] {
		return
	}
	digest := g.NodeDigests[name]
	if digest == nil {
		return
	}
	_, round, source, _ := ExtractName(name)
	if g.oldestAvailable.Add(component.OldestCandidate{Name: name, Hash: string(digest.NodeHash), Round: round, Source: source}) == nil {
		g.edgeAvailable[name] = true
		g.indexWeakSelfLinks(name)
		if g.oldVertexSet[name] {
			_ = g.oldestSelf.Add(component.OldestCandidate{Name: name, Hash: string(digest.NodeHash), Round: round, Source: source})
		}
	}
}

func (g *GraphClownfish) resetEdgeAvailability() {
	g.oldestAvailable, g.oldestSelf = component.OldestCandidates{}, component.OldestCandidates{}
	g.edgeAvailable = make(map[string]bool)
	g.weakSelfChildren = nil
	g.weakCoverageOwner, g.weakCoverage = nil, nil
}

func (g *GraphClownfish) retireOrderedEdge(name string) {
	g.edgeOrdered[name] = true
	g.retireWeakSelfLinks(name)
	g.oldestAvailable.Remove(name)
	g.RemoveOldVertex(name)
}

func (g *GraphClownfish) AddOldVertex(ref *NodeRef) {
	if ref == nil || ref.Cert == nil || !g.edgeAvailable[ref.NodeId] || g.edgeOrdered[ref.NodeId] || g.oldVertexSet[ref.NodeId] {
		return
	}
	digest := g.NodeDigests[ref.NodeId]
	if digest == nil || !bytes.Equal(digest.NodeHash, ref.NodeHash) {
		return
	}
	_, round, source, _ := ExtractName(ref.NodeId)
	if err := g.oldestSelf.Add(component.OldestCandidate{Name: ref.NodeId, Hash: string(ref.NodeHash), Round: round, Source: source}); err != nil {
		return
	}
	g.oldVertexSet[ref.NodeId] = true
	g.OldVertices = append(g.OldVertices, cloneNodeRef(ref))
}

func (g *GraphClownfish) RemoveOldVertex(name string) {
	if !g.oldVertexSet[name] {
		return
	}
	delete(g.oldVertexSet, name)
	g.oldestSelf.Remove(name)
	newOld := make([]*NodeRef, 0, len(g.OldVertices))
	for _, ref := range g.OldVertices {
		if ref.NodeId != name {
			newOld = append(newOld, ref)
		}
	}
	g.OldVertices = newOld
}

func (g *GraphClownfish) selectSelfEdges(v *NodeClownfish, view, self int, ordered map[string]bool, caps ...int) {
	started := time.Now()
	v.SelfEdges = nil
	g.LastSelfSelection = component.EdgeSelectionWork{}
	limit := 1
	if len(caps) > 0 {
		limit = caps[0]
	}
	stats := optionalEdgeSelectionStats{Recorded: true, Cap: limit, Available: g.oldestSelf.CountThrough(view - 1)}
	defer func() { stats.ElapsedNS = time.Since(started).Nanoseconds(); v.dataEdgeSelection.Self = stats }()
	defer func() { g.weakCoverageOwner, g.weakCoverage = nil, nil }()
	if limit <= 0 || stats.Available == 0 {
		return
	}
	coverage := g.weakCoverage
	before := component.EdgeSelectionWork{}
	if g.weakCoverageOwner != v || coverage == nil {
		coverage = &dataEdgeCoverage{visited: make(map[string]bool)}
		g.coverDataEdges(v.StrongEdge, coverage)
		if v.LeaderEdge != nil {
			g.coverDataEdges([]*NodeRef{v.LeaderEdge}, coverage)
		}
	} else {
		before = coverage.work
	}
	// Include the final choice even when it filled the weak-edge limit.
	g.coverDataEdges(v.WeakEdge, coverage)
	g.oldestSelf.Range(view-1, func(candidate component.OldestCandidate) bool {
		coverage.work.Candidates++
		stats.Considered++
		if candidate.Source != self || ordered[candidate.Name] || g.edgeOrdered[candidate.Name] || !g.edgeAvailable[candidate.Name] || coverage.visited[candidate.Name] {
			if coverage.visited[candidate.Name] {
				stats.CoveredSkipped++
			}
			return true
		}
		ref := &g.NodeDigests[candidate.Name].NodeRef
		if ref.Cert == nil {
			return true
		}
		v.SelfEdges = append(v.SelfEdges, cloneNodeRef(ref))
		stats.Selected++
		stats.SelectedAges = append(stats.SelectedAges, view-candidate.Round)
		if len(v.SelfEdges) == limit {
			stats.CapFilled = true
			return false
		}
		g.coverDataEdges([]*NodeRef{ref}, coverage)
		return true
	})
	g.LastSelfSelection = component.EdgeSelectionWork{Candidates: coverage.work.Candidates - before.Candidates, Nodes: coverage.work.Nodes - before.Nodes, Edges: coverage.work.Edges - before.Edges}
	stats.Work = g.LastSelfSelection
}

func (g *GraphClownfish) SetLeaderEdge(v *NodeClownfish) {
	if g.LastLeader != nil {
		v.LeaderEdge = cloneNodeRef(g.LastLeader)
	}
}

func (g *GraphClownfish) HasEnoughNodes(view int, n int, threshold int) bool {
	return g.SeenCountByView[view] >= threshold
}

func (g *GraphClownfish) HasEnoughFirstMessages(view int, threshold int) bool {
	return g.FirstMsgCountByView[view] >= threshold
}

func (g *GraphClownfish) HasEnoughVoteTo(name string, view int, n int, threshold int) bool {
	return g.OrdinaryVoteCount(view, name) >= threshold
}

func (g *GraphClownfish) GetFMVPerView(view int, n int) map[string]map[string]bool {
	result := make(map[string]map[string]bool)
	target := GetCBCName(view-1, LeaderForView(view-1, g.N, g.leaderSelection))
	for _, name := range g.SeenNodeNamesByView[view] {
		if !g.voteIndexed[name] {
			continue
		}
		_, _, source, _ := ExtractName(name)
		result[name] = make(map[string]bool)
		if g.votes.HasOrdinary(view, target, source) {
			result[name][target] = true
		}
	}
	return result
}

func (g *GraphClownfish) GetNodeRefPerView(view int, n int) []*NodeRef {
	result := make([]*NodeRef, 0, len(g.SeenNodeRefsByView[view]))
	for _, ref := range g.SeenNodeRefsByView[view] {
		result = append(result, cloneNodeRef(ref))
	}
	return result
}

func (g *GraphClownfish) GetNonAnchorNodeRefPerView(view int, n int, anchor int) []*NodeRef {
	result := make([]*NodeRef, 0)
	for _, nodeRef := range g.SeenNodeRefsByView[view] {
		_, _, proposer, _ := ExtractName(nodeRef.NodeId)
		if proposer != anchor {
			result = append(result, cloneNodeRef(nodeRef))
		}
	}
	return result
}

func (g *GraphClownfish) StoreNodeDigest(node *NodeClownfish, nodeHash hashTools.Hash, name string, qc *QC) {
	g.storeFrozenNodeDigest(node.Clone(), nodeHash, name, qc)
}

func (g *GraphClownfish) storeFrozenNodeDigest(node *NodeClownfish, nodeHash hashTools.Hash, name string, qc *QC) {
	if _, exists := g.NodeDigests[name]; !exists {
		g.NodeQCs[name] = cloneQC(qc)
		g.NodeDigests[name] = node.GetNodeDigest(name, qc)
		g.NodeDigests[name].NodeHash = cloneHash(nodeHash)
		g.Node[name] = node
	}
}

func (g *GraphClownfish) AddNodeAndItsEdge(node *NodeClownfish, nodeHash hashTools.Hash, name string, qc *QC) []string {
	return g.addFrozenNodeAndItsEdge(node.Clone(), nodeHash, name, qc)
}

func (g *GraphClownfish) addFrozenNodeAndItsEdge(node *NodeClownfish, nodeHash hashTools.Hash, name string, qc *QC) []string {
	if existing, exists := g.NodeDigests[name]; exists {
		// A late body must match the admitted header.
		current := g.Node[name]
		if bytes.Equal(existing.NodeHash, nodeHash) && node != nil && (current == nil || len(current.Proposal) != current.ProposalSize) && len(node.Proposal) == node.ProposalSize && (len(node.Proposal) == 0 || bytes.Equal(hashTools.Sha256(node.Proposal), node.ProposalHash)) {
			g.Node[name] = node
			return []string{name}
		}
		return nil
	}
	g.storeFrozenNodeDigest(node, nodeHash, name, qc)
	edgeNames := node.GetEdgeName()
	var onFirstSeen func(string)
	updated := g.GraphBase.addNodeName(name, edgeNames, onFirstSeen)
	for _, updatedName := range updated {
		g.indexSeenNode(updatedName)
	}
	return updated
}

// Only an edge to the previous round's leader counts as an ordinary vote.
func (g *GraphClownfish) recordOrdinaryVote(node *NodeClownfish, name string) bool {
	if g.voteIndexed[name] {
		return false
	}
	kind, round, source, err := ExtractName(name)
	if err != nil || kind != "cbc" || round < 1 || source < 0 || source >= g.N || name != GetCBCName(round, source) {
		return false
	}
	g.voteIndexed[name] = true
	if round < 2 || node.LeaderEdge == nil {
		return false
	}
	target := g.anchorName(round - 1)
	if node.LeaderEdge.NodeId != target {
		return false
	}
	change := g.votes.RecordOrdinary(round, target, source)
	return change.Added
}

func (g *GraphClownfish) AddFirstMsgVote(fmv *NodeClownfish, name string) bool {
	g.indexFirstMessage(name)
	return g.recordOrdinaryVote(fmv, name)
}

func (g *GraphClownfish) CountCommitVotes(round int, target string, leader int) int {
	counts := g.votes.Counts(round, target)
	if counts.Fast != 0 && target != GetCBCName(round-1, leader) {
		return counts.Ordinary
	}
	return counts.Effective
}

type CommitAndJumpClownfish struct {
	dataEdgePolicy    component.DataEdgePolicy
	dataEdgePolicySet bool
	Lock              sync.RWMutex
	Graph             *GraphClownfish
	NVCs              map[int]*QCBase
	TCs               map[int]*QCBase
	tcMode            bool
	balancedBroadcast bool
	SentNoVote        map[int]bool
	SentVote          map[int]bool // leader round, shared by ordinary votes and FastVotes
	sentFastVotes     map[int]bool
	censorship        byzantine.Config
	attackWaitRounds  map[int]bool
	sentProposals     map[int]bool
	CommitAnchorBase
	publishLock         sync.Mutex
	commitPublisher     component.OrderedCommitPublisher
	orderingAvailable   *component.AvailableOrderingView
	orderingPolicy      orderingAvailabilityPolicy
	JumpCase            map[int]int
	database            component.Database
	thresSign           *thressign.ThresSignContext
	certStore           *VerifiedCertStore
	validatedRefNode    map[validationKey]struct{}
	validatedNodeQC     map[validationKey]struct{}
	leaderSelection     string
	roundSyncMode       string
	fastVoteLeaderRound int
	votedLeaderRound    int
	votedLeaderRef      *NodeRef
	n                   int
	f                   int
	selfID              int
	logLevel            int
	log                 *log.Logger
}

type validationKey struct {
	nodeID   string
	nodeHash string
}

func newValidationKey(nodeID string, nodeHash hashTools.Hash) validationKey {
	return validationKey{nodeID: nodeID, nodeHash: string(nodeHash)}
}

func NewCommitAndJumpClownfish(n, f int, selfID int, database component.Database, thresSign *thressign.ThresSignContext, certStore *VerifiedCertStore, logger *log.Logger, logLevel int) *CommitAndJumpClownfish {
	if certStore == nil {
		certStore = NewVerifiedCertStore()
	}
	_ = certStore.bindContext(thresSign)
	return &CommitAndJumpClownfish{
		Graph:            NewGraphClownfish(n, logLevel, logger),
		NVCs:             make(map[int]*QCBase),
		TCs:              make(map[int]*QCBase),
		SentNoVote:       make(map[int]bool),
		SentVote:         make(map[int]bool),
		sentFastVotes:    make(map[int]bool),
		sentProposals:    make(map[int]bool),
		CommitAnchorBase: *NewCommitAnchorBase(logLevel, logger),
		JumpCase:         make(map[int]int),
		database:         database,
		thresSign:        thresSign,
		certStore:        certStore,
		validatedRefNode: make(map[validationKey]struct{}),
		validatedNodeQC:  make(map[validationKey]struct{}),
		leaderSelection:  component.LeaderSelectionDefault,
		roundSyncMode:    "basic",
		n:                n,
		f:                f,
		selfID:           selfID,
		logLevel:         logLevel,
		log:              logger,
	}
}

func (c *CommitAndJumpClownfish) SetLeaderSelectionMode(mode string) {
	c.Lock.Lock()
	defer c.Lock.Unlock()
	c.leaderSelection = component.NormalizeLeaderSelectionMode(mode)
	if c.Graph.leaderSelection != c.leaderSelection {
		c.Graph.leaderSelection = c.leaderSelection
		clear(c.Graph.anchorNames)
	}
}

func (c *CommitAndJumpClownfish) SetRoundSyncMode(mode string) error {
	if mode != RoundSyncBasic && mode != RoundSyncPrevious && mode != RoundSyncOff {
		return errors.New("unsupported Clownfish round sync mode")
	}
	c.Lock.Lock()
	defer c.Lock.Unlock()
	if mode == "newround_prev_round" {
		if c.tcMode {
			return errors.New("NewRound assistance is not supported by Clownfish+TC")
		}
		if err := c.certStore.BindNewRoundContext(c.thresSign, c.n, c.f); err != nil {
			return err
		}
	}
	c.roundSyncMode = mode
	return nil
}

func (c *CommitAndJumpClownfish) AddNode(name string, nodeHash hashTools.Hash, node *NodeClownfish, qc *QC) ([]string, error) {
	return c.addNode(name, nodeHash, node, qc, false)
}

// addFrozenNode verifies the CBC snapshot independently.
func (c *CommitAndJumpClownfish) addFrozenNode(name string, node *NodeClownfish, qc *QC) ([]string, error) {
	return c.addNode(name, nil, node, qc, true)
}

func (c *CommitAndJumpClownfish) addNode(name string, nodeHash hashTools.Hash, node *NodeClownfish, qc *QC, frozen bool) ([]string, error) {
	c.Lock.Lock()
	defer c.Lock.Unlock()
	if node == nil {
		var err error
		node, err = LoadNodeClownfishFromDatabase(c.database, nodeHash)
		if err != nil {
			log.Println(err)
			return nil, err
		}
	}
	var err error
	nodeHash, err = validateNodeClownfishHash(nodeHash, node)
	if err != nil {
		return nil, err
	}
	if c.tcMode {
		if err := validateTCVertexAt(name, node, c.n, c.f, c.leaderSelection, c.thresSign, c.certStore, "graph_add_node", "CommitAndJumpClownfish.Lock"); err != nil {
			return nil, err
		}
	}
	if c.censorship.Enabled || c.roundSyncMode == RoundSyncPrevious || c.roundSyncMode == RoundSyncOff {
		if err := validateClownfishVertex(name, node, c.n, c.f, c.leaderSelection, true); err != nil {
			return nil, err
		}
	}
	if previous := c.Graph.NodeDigests[name]; previous != nil && !bytes.Equal(previous.NodeHash, nodeHash) {
		return nil, fmt.Errorf("conflicting certified vertex instance %s", name)
	}
	// Detach caller-owned data before admission.
	if !frozen {
		node = node.Clone()
	}
	key := newValidationKey(name, nodeHash)

	if err := validateNodeQCScope(qc, c.thresSign); err != nil {
		return nil, err
	}
	if err := validateNodeQCMetadata(name, nodeHash, qc); err != nil {
		return nil, err
	}
	kind, round, source, err := ExtractName(name)
	if err != nil || kind != "cbc" || round < 1 || source < 0 || source >= c.n || GetCBCName(round, source) != name {
		return nil, errors.New("certified ref: invalid committee instance")
	}
	if err := c.certStore.bindContext(c.thresSign); err != nil {
		return nil, err
	}
	// Verify the QC independently on first graph admission.
	_, graphVerified := c.validatedNodeQC[key]
	if !graphVerified || !c.certStore.matches(qc, c.thresSign) {
		if err := ValidateNodeQC(name, nodeHash, qc, c.thresSign); err != nil {
			return nil, err
		}
		c.certStore.MarkVerifiedQC(qc)
		if !c.certStore.matches(qc, c.thresSign) {
			return nil, errors.New("conflicting authenticated QC bytes")
		}
	}
	c.validatedNodeQC[key] = struct{}{}
	if _, ok := c.validatedRefNode[key]; !ok {
		if err := ValidateNodeClownfishRefs(node, c.thresSign, c.certStore); err != nil {
			return nil, err
		}
		c.validatedRefNode[key] = struct{}{}
	}

	_, view, proposer, _ := ExtractName(name)
	if !c.tcMode && node.NVC != nil && !validRecoveryQCAt(node.NVC, GetNovoteName(view-1), c.thresSign, "graph_embedded_nvc", "CommitAndJumpClownfish.Lock") {
		return nil, errors.New("invalid embedded NVC")
	}
	if node.NVC != nil {
		c.NVCs[view-1] = cloneQCBase(node.NVC)
	}
	if c.tcMode {
		if node.TC != nil {
			c.TCs[view-1] = cloneQCBase(node.TC)
		}
		if node.NVC != nil {
			c.NVCs[view-1] = cloneQCBase(node.NVC)
		}
	}
	completeBody := len(node.Proposal) == node.ProposalSize && ((node.ProposalSize == 0 && len(node.ProposalHash) == 0) || (node.ProposalSize > 0 && hashTools.Sha256(node.Proposal).Equal(node.ProposalHash)))
	if completeBody {
		c.certStore.markBodyPresent(name, nodeHash)
	}
	c.Graph.recordOrdinaryVote(node, name)

	if proposer == c.GetAnchor(view) && view > c.Graph.LastLeaderRound {
		c.Graph.LastLeaderRound = view
		if !c.SentNoVote[view] {
			c.Graph.LastLeader = NewNodeRef(name, nodeHash, qc)
		} else {
			c.Graph.LastLeader = nil
		}
	}

	updated := c.Graph.addFrozenNodeAndItsEdge(node, nodeHash, name, qc)
	updated = mergeOrderingAvailable(updated, c.admitOrderingAvailableLocked(name))
	for _, updatedName := range updated {
		available := c.orderingAvailable.Ready(updatedName)
		if available {
			c.Graph.indexEdgeAvailable(updatedName)
		}
		_, _, updatedProposer, _ := ExtractName(updatedName)
		if !available || updatedProposer != c.selfID || c.CommittedNode[updatedName] {
			continue
		}
		if ref, ok := c.Graph.NodeDigests[updatedName]; ok {
			// Coverage transfers only once the carrier is certified and usable.
			for _, covered := range c.Graph.Node[updatedName].SelfEdges {
				_, coveredRound, owner, _ := ExtractName(covered.NodeId)
				_, carrierRound, _, _ := ExtractName(updatedName)
				if owner == c.selfID && coveredRound < carrierRound {
					c.Graph.RemoveOldVertex(covered.NodeId)
				}
			}
			c.Graph.AddOldVertex(&ref.NodeRef)
		}
	}
	return updated, nil
}

func (c *CommitAndJumpClownfish) AddFirstMsgVote(name string, nodeHash hashTools.Hash, node *NodeClownfish) error {
	c.Lock.Lock()
	defer c.Lock.Unlock()
	if node == nil {
		var err error
		node, err = LoadNodeClownfishFromDatabase(c.database, nodeHash)
		if err != nil {
			log.Println(err)
			return err
		}
		if c.logLevel > 2 {
			c.log.Println("[INFO] AddFirstMsgVote", node.Hash().String(), nodeHash.String())
			c.log.Println("[INFO] AddFirstMsgVote", name, len(node.StrongEdge), c.Graph.voteIndexed[name])
		}
	}
	var err error
	nodeHash, err = validateNodeClownfishHash(nodeHash, node)
	if err != nil {
		return err
	}
	if c.tcMode {
		if err := validateTCVertexAt(name, node, c.n, c.f, c.leaderSelection, c.thresSign, c.certStore, "graph_first_message", "CommitAndJumpClownfish.Lock"); err != nil {
			return err
		}
	}
	if c.censorship.Enabled || c.roundSyncMode == RoundSyncPrevious || c.roundSyncMode == RoundSyncOff {
		if err := validateClownfishVertex(name, node, c.n, c.f, c.leaderSelection, true); err != nil {
			return err
		}
	}
	key := newValidationKey(name, nodeHash)
	if _, ok := c.validatedRefNode[key]; !ok {
		if err := ValidateNodeClownfishRefs(node, c.thresSign, c.certStore); err != nil {
			return err
		}
		c.validatedRefNode[key] = struct{}{}
	}
	if c.tcMode {
		_, view, _, _ := ExtractName(name)
		if node.TC != nil {
			c.TCs[view-1] = cloneQCBase(node.TC)
		}
		if node.NVC != nil {
			c.NVCs[view-1] = cloneQCBase(node.NVC)
		}
	}
	_, view, _, _ := ExtractName(name)
	if node.NVC != nil {
		if !c.tcMode && !validRecoveryQCAt(node.NVC, GetNovoteName(view-1), c.thresSign, "graph_first_nvc", "CommitAndJumpClownfish.Lock") {
			return errors.New("invalid embedded NVC")
		}
		c.NVCs[view-1] = cloneQCBase(node.NVC)
	}
	c.Graph.AddFirstMsgVote(node, name)
	return nil
}

// Record send promises under the graph lock.
func (c *CommitAndJumpClownfish) MarkNoVoteSent(view int) {
	c.TrySendNoVote(view, func() bool { return true })
}

func (c *CommitAndJumpClownfish) TrySendNoVote(view int, send func() bool) bool {
	c.Lock.Lock()
	defer c.Lock.Unlock()
	if view < 1 || c.SentNoVote[view] || c.SentVote[view] || c.NVCs[view] != nil || c.leaderKnownLocked(view) {
		return false
	}
	if !send() {
		return false
	}
	c.SentNoVote[view] = true
	if c.Graph.LastLeader != nil {
		_, r, _, _ := ExtractName(c.Graph.LastLeader.NodeId)
		if r == view {
			c.Graph.LastLeader = nil
		}
	}
	return true
}

func (c *CommitAndJumpClownfish) fastVoteStatus(voteRound int) string {
	c.Lock.RLock()
	defer c.Lock.RUnlock()
	return c.fastVoteStatusLocked(voteRound)
}

func (c *CommitAndJumpClownfish) fastVoteStatusLocked(voteRound int) string {
	r := voteRound - 1
	switch {
	case r < 1:
		return "invalid_vote_round"
	case c.SentNoVote[r]:
		return "sent_novote"
	case c.NVCs[r] != nil:
		return "nvc_known"
	case c.sentFastVotes[voteRound]:
		return "duplicate_fastvote"
	case c.sentProposals[voteRound]:
		return "proposal_already_sent"
	case c.censorship.IsByzantine(c.selfID) && c.censorship.IsTarget(c.GetAnchor(r)):
		return "targeted_T_leader_policy"
	case !c.leaderKnownLocked(r):
		return "leader_unavailable"
	default:
		return "eligible"
	}
}

func (c *CommitAndJumpClownfish) TrySendFastVote(voteRound int, send func() bool) bool {
	c.Lock.Lock()
	defer c.Lock.Unlock()
	r := voteRound - 1
	reason := c.fastVoteStatusLocked(voteRound)
	if reason != "eligible" {
		return false
	}
	if !send() {
		return false
	}
	c.recordLeaderVoteLocked(c.certifiedLeaderRefLocked(r))
	c.fastVoteLeaderRound = max(c.fastVoteLeaderRound, r)
	c.sentFastVotes[voteRound] = true
	return true
}

func (c *CommitAndJumpClownfish) SendProposal(view int, node *NodeClownfish, send func()) bool {
	return c.TrySendProposal(view, node, func() bool { send(); return true })
}

func (c *CommitAndJumpClownfish) TrySendProposal(view int, node *NodeClownfish, send func() bool) bool {
	c.Lock.Lock()
	defer c.Lock.Unlock()
	if node == nil || !c.coversFastVoteLocked(node.LeaderEdge) || c.sentProposals[view] || c.sentFastVotes[view] {
		return false
	}
	if c.censorship.IsByzantine(c.selfID) && view > 1 && !c.legalTargetedLeaderIdentityLocked(view, node.LeaderEdge) {
		return false
	}
	// Every leader edge binds the sender, even before its body arrives.
	var votedRef *NodeRef
	if node.LeaderEdge != nil {
		ref := node.LeaderEdge
		kind, r, p, _ := ExtractName(ref.NodeId)
		if kind != "cbc" || r < 1 || r >= view || p != c.GetAnchor(r) || ref.NodeId != GetCBCName(r, p) || c.SentNoVote[r] || (!c.censorship.IsByzantine(c.selfID) && r < c.votedLeaderRound) {
			return false
		}
		votedRef = c.trustedNodeRefLocked(ref)
		if votedRef == nil {
			if ValidateNodeQC(ref.NodeId, ref.NodeHash, ref.Cert, c.thresSign) != nil {
				return false
			}
			c.certStore.PutVerifiedQC(ref.Cert)
			votedRef = NewNodeRef(ref.NodeId, ref.NodeHash, ref.Cert)
		}
	}
	if !send() {
		return false
	}
	if votedRef != nil {
		c.recordLeaderVoteLocked(votedRef)
	}
	if c.sentProposals == nil {
		c.sentProposals = make(map[int]bool)
	}
	c.sentProposals[view] = true
	return true
}

func (c *CommitAndJumpClownfish) recordLeaderVoteLocked(ref *NodeRef) {
	_, round, _, _ := ExtractName(ref.NodeId)
	c.SentVote[round] = true
	if round >= c.votedLeaderRound {
		c.votedLeaderRound = round
		c.votedLeaderRef = cloneNodeRef(ref)
	}
	if round >= c.Graph.LastLeaderRound {
		c.Graph.LastLeaderRound = round
		c.Graph.LastLeader = cloneNodeRef(ref)
	}
}

func (c *CommitAndJumpClownfish) AddNVC(view int, nvc *QCBase) {
	c.Lock.Lock()
	defer c.Lock.Unlock()
	if !validRecoveryQCAt(nvc, GetNovoteName(view), c.thresSign, "graph_add_nvc", "CommitAndJumpClownfish.Lock") {
		return
	}
	c.NVCs[view] = cloneQCBase(nvc)
}

func (c *CommitAndJumpClownfish) AddFastVote(fv *FastVote) {
	c.Lock.Lock()
	defer c.Lock.Unlock()
	if fv == nil || fv.Round < 2 || fv.Source < 0 || fv.Source >= c.n || fv.Leader != c.GetAnchor(fv.Round-1) {
		return
	}
	c.Graph.AddFastVote(fv)
}

func (c *CommitAndJumpClownfish) HasSeenCBC(name string) bool {
	c.Lock.RLock()
	defer c.Lock.RUnlock()
	return c.Graph.SeeHistory[name]
}

func (c *CommitAndJumpClownfish) HasNVC(view int) bool {
	c.Lock.RLock()
	defer c.Lock.RUnlock()
	return c.NVCs[view] != nil
}

func (c *CommitAndJumpClownfish) HasEnoughDeliveredNodes(view int, threshold int) bool {
	c.Lock.RLock()
	defer c.Lock.RUnlock()
	return c.Graph.HasEnoughNodes(view, c.n, threshold)
}

func (c *CommitAndJumpClownfish) BuildNode(view int, selfId int, proposal []byte) *NodeClownfish {
	c.Lock.Lock()
	defer c.Lock.Unlock()

	if c.tcMode {
		return c.buildTCNodeLocked(view, selfId, proposal)
	}
	anchor := c.GetAnchor(view)
	strongEdges := make([]*NodeRef, 0)
	if selfId == anchor && view > 1 {
		refs := c.controlRefsLocked(view - 1)
		mandatory := ""
		if c.NVCs[view-1] == nil {
			mandatory = GetCBCName(view-1, c.GetAnchor(view-1))
		}
		if len(refs) < c.n-c.f || (!c.roundLeaderReadyLocked(view-1) && c.NVCs[view-1] == nil) {
			return nil
		}
		if c.censorship.IsByzantine(selfId) {
			strongEdges = c.selectStrongReferencesLocked(refs, mandatory, c.n-c.f)
		} else {
			strongEdges = c.availableStrongReferencesLocked(refs, mandatory)
		}
	}
	leader, reason := c.selectLeaderEdgeWithReasonLocked(view, selfId)
	if !c.coversFastVoteLocked(leader) {
		return nil
	}
	if view > 1 && c.censorship.IsByzantine(selfId) && leader == nil {
		return nil
	}
	node := newNodeClownfish(strongEdges, nil, leader, nil, nil, proposal)
	node.targetedSelectionReason = reason
	if selfId == anchor {
		previous := GetCBCName(view-1, c.GetAnchor(view-1))
		hasPrevious := false
		for _, ref := range strongEdges {
			if ref.NodeId == previous {
				hasPrevious = true
			}
		}
		if view > 1 && !hasPrevious {
			node.NVC = cloneQCBase(c.NVCs[view-1])
		}
		node.WeakEdge = c.Graph.selectWeakEdges(node, view, c.f, c.censorship, selfId)
	}
	c.setSelfEdgesLocked(node, view, selfId)
	c.setRandomEdgesLocked(node, view, selfId)
	return node
}

// trustedNodeRefLocked returns the stored QC for this identity.
func (c *CommitAndJumpClownfish) trustedNodeRefLocked(ref *NodeRef) *NodeRef {
	if ref == nil || validateNodeQCMetadata(ref.NodeId, ref.NodeHash, ref.Cert) != nil {
		return nil
	}
	trusted, ok := c.certStore.GetVerifiedQC(ref.NodeId, ref.NodeHash)
	if !ok || !bytes.Equal(trusted.QC, ref.Cert.QC) {
		return nil
	}
	return NewNodeRef(trusted.NodeId, trusted.NodeHash, trusted)
}

func (c *CommitAndJumpClownfish) certifiedProposalRefsLocked(view int, refs []*NodeRef, previousLeader *NodeRef, nvc *QCBase) ([]*NodeRef, *NodeRef, bool) {
	if c.roundSyncMode != "newround_prev_round" || c.tcMode || view <= 1 || c.selfID != c.GetAnchor(view) || c.sentProposals[view] || len(refs) != c.n-c.f || (previousLeader == nil) == (nvc == nil) {
		return nil, nil, false
	}
	if !c.censorship.IsByzantine(c.selfID) && view <= c.votedLeaderRound {
		return nil, nil, false
	}
	if c.censorship.IsByzantine(c.selfID) && c.selectLeaderEdgeLocked(view, c.selfID) == nil {
		return nil, nil, false
	}
	seen := make(map[int]bool, len(refs))
	trustedRefs := make([]*NodeRef, 0, len(refs))
	previousName := GetCBCName(view-1, c.GetAnchor(view-1))
	var previousStrong *NodeRef
	for _, ref := range refs {
		trusted := c.trustedNodeRefLocked(ref)
		if trusted == nil || !c.availableRefLocked(trusted) {
			return nil, nil, false
		}
		kind, round, source, _ := ExtractName(trusted.NodeId)
		if kind != "cbc" || round != view-1 || source < 0 || source >= c.n || trusted.NodeId != GetCBCName(round, source) || seen[source] {
			return nil, nil, false
		}
		seen[source] = true
		trustedRefs = append(trustedRefs, trusted)
		if trusted.NodeId == previousName {
			previousStrong = trusted
		}
	}
	var trustedPrevious *NodeRef
	if previousLeader != nil {
		trustedPrevious = c.trustedNodeRefLocked(previousLeader)
		if trustedPrevious == nil || previousStrong == nil || trustedPrevious.NodeId != previousName || !trustedPrevious.NodeHash.Equal(previousStrong.NodeHash) || !bytes.Equal(trustedPrevious.Cert.QC, previousStrong.Cert.QC) {
			return nil, nil, false
		}
	} else if !bytes.Equal(nvc.BaseBytes, []byte(GetNovoteName(view-1))) {
		return nil, nil, false
	}
	if !c.fastVoteEdgeAvailableLocked(view) {
		return nil, nil, false
	}
	return trustedRefs, trustedPrevious, true
}

// CertifiedProposalReady checks the leader's proposal prerequisites.
func (c *CommitAndJumpClownfish) CertifiedProposalReady(view int, refs []*NodeRef, previousLeader *NodeRef, nvc *QCBase) bool {
	// Verify recovery evidence outside the graph lock.
	if nvc != nil && !validRecoveryQCAt(nvc, GetNovoteName(view-1), c.thresSign, "certified_proposal_ready_nvc", "") {
		return false
	}
	c.Lock.RLock()
	defer c.Lock.RUnlock()
	_, _, ready := c.certifiedProposalRefsLocked(view, refs, previousLeader, nvc)
	return ready
}

func (c *CommitAndJumpClownfish) highestKnownRoundLocked() int {
	maxRound := max(1, c.certStore.HighestVerifiedRound())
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

func (c *CommitAndJumpClownfish) CanAdvance(curState *ClownfishState) (bool, *ClownfishState, int, int) {
	c.Lock.Lock()
	defer c.Lock.Unlock()
	c.syncCertifiedLeaderLocked()
	if c.tcMode {
		return c.canAdvanceTCLocked(curState)
	}
	targetRound := curState.view
	rule1Max := curState.view
	maxRound := c.highestKnownRoundLocked()
	for r := curState.view; r <= maxRound; r++ {
		anchor := c.GetAnchor(r)
		hasLeader := c.leaderKnownLocked(r)
		hasNVC := c.NVCs[r] != nil
		attackBypass := c.censorship.IsByzantine(c.selfID) && c.selfID != c.GetAnchor(r+1) && c.censorship.IsHonestRole(anchor) && c.Graph.HasEnoughNodes(r, c.n, c.n-c.f) && c.selectLeaderEdgeLocked(r+1, c.selfID) != nil
		if !(hasLeader || hasNVC || attackBypass) {
			continue
		}
		if ((c.roundLeaderReadyLocked(r) || hasNVC) && c.controlQuorumLocked(r)) || attackBypass {
			if r+1 > rule1Max {
				rule1Max = r + 1
			}
			if r+1 > targetRound {
				targetRound = r + 1
			}
		}
		if (hasLeader || hasNVC) && c.Graph.HasEnoughFirstMessages(r+1, c.f+1) && r+1 > targetRound {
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
	var skipped, sent []int
	for r := curState.view; r < targetRound; r++ {
		if r < 2 {
			continue
		}
		if c.sentProposals[r] {
			sent = append(sent, r)
		} else {
			skipped = append(skipped, r)
		}
	}
	if len(skipped) > 0 {
		skipStart = skipped[0]
		skipEnd = skipped[len(skipped)-1]
	}
	return true, NewClownfishState(targetRound, CL_PROPOSE), skipStart, skipEnd
}

func (c *CommitAndJumpClownfish) CanCommit(view int) (bool, string) {
	return c.canCommit(view, false)
}

func (c *CommitAndJumpClownfish) canCommitForPublication(view int) (bool, string) {
	return c.canCommit(view, true)
}

func (c *CommitAndJumpClownfish) canCommit(view int, publication bool) (bool, string) {
	c.Lock.Lock()
	if publication && view <= c.Ordering.Frontier && len(c.Ordering.Pending) == 0 &&
		c.logLevel <= 4 {
		c.Lock.Unlock()
		return false, ""
	}
	defer c.Lock.Unlock()
	anchorName := c.Graph.anchorName(view)

	totalVotes := c.Graph.votes.Counts(view+1, anchorName).Effective
	if !c.Graph.SeeHistory[anchorName] {
		return false, anchorName
	}

	if totalVotes >= c.n-c.f {
		return true, anchorName
	}
	return false, anchorName
}

func (c *CommitAndJumpClownfish) GetAnchor(view int) int {
	a := LeaderForView(view, c.n, c.leaderSelection)
	return a
}

func (c *CommitAndJumpClownfish) GetNodeHead(view int, selfId int) ([]*NodeRef, []*NodeRef, *QCBase) {
	c.Lock.RLock()
	defer c.Lock.RUnlock()
	anchor := c.GetAnchor(view)
	strongEdges := make([]*NodeRef, 0)
	if selfId == anchor {
		strongEdges = c.Graph.GetNodeRefPerView(view-1, c.n)
	} else {
		leaderName := GetCBCName(view-1, anchor)
		if digest, ok := c.Graph.NodeDigests[leaderName]; ok {
			strongEdges = append(strongEdges, cloneNodeRef(&digest.NodeRef))
		}
	}
	nvc := c.NVCs[view-1]
	return strongEdges, nil, nvc
}

func (c *CommitAndJumpClownfish) PrintGraph() map[string]map[string]bool {
	c.Lock.RLock()
	defer c.Lock.RUnlock()
	return c.Graph.AdjList
}

// orderingVertexLocked normalizes a verified body under the graph lock.
func (c *CommitAndJumpClownfish) orderingVertexLocked(name string) (component.OrderingVertex, error) {
	digest, node := c.Graph.NodeDigests[name], c.Graph.Node[name]
	if digest == nil || node == nil {
		return component.OrderingVertex{}, fmt.Errorf("missing authenticated body %s", name)
	}
	kind, round, source, err := ExtractName(name)
	if err != nil || kind != "cbc" || round < 1 || source < 0 || source >= c.n || GetCBCName(round, source) != name {
		return component.OrderingVertex{}, fmt.Errorf("invalid vertex instance %s", name)
	}
	if err := validateClownfishVertex(name, node, c.n, c.f, c.leaderSelection, c.censorship.Enabled && !c.tcMode); err != nil {
		return component.OrderingVertex{}, err
	}
	if len(node.Proposal) != node.ProposalSize || (len(node.Proposal) > 0 && !bytes.Equal(hashTools.Sha256(node.Proposal), node.ProposalHash)) || (node.ProposalSize == 0 && len(node.ProposalHash) > 0) {
		return component.OrderingVertex{}, fmt.Errorf("missing or hash-mismatched proposal body %s", name)
	}
	if !bytes.Equal(node.Hash(), digest.NodeHash) {
		return component.OrderingVertex{}, fmt.Errorf("authenticated body changed %s", name)
	}
	if _, ok := c.validatedNodeQC[newValidationKey(name, digest.NodeHash)]; !ok {
		return component.OrderingVertex{}, fmt.Errorf("missing verified QC %s", name)
	}
	v := component.OrderingVertex{Name: name, Round: round, Source: source, Hash: cloneHash(digest.NodeHash), Proposal: append([]byte(nil), node.Proposal...)}
	control := map[string]bool{}
	for _, ref := range node.StrongEdge {
		if ref != nil {
			control[ref.NodeId] = true
		}
	}
	if node.LeaderEdge != nil {
		control[node.LeaderEdge.NodeId] = true
	}
	for _, ref := range node.GetEdge() {
		if ref == nil {
			return v, fmt.Errorf("nil reference in %s", name)
		}
		rk, rr, rp, re := ExtractName(ref.NodeId)
		if re != nil || rk != "cbc" || rr < 1 || rr >= round || rp < 0 || rp >= c.n || GetCBCName(rr, rp) != ref.NodeId {
			return v, fmt.Errorf("noncanonical/non-earlier reference %s -> %s", name, ref.NodeId)
		}
		v.References = append(v.References, component.OrderingReference{Name: ref.NodeId, Hash: cloneHash(ref.NodeHash), Control: control[ref.NodeId]})
	}
	return v, nil
}

func (c *CommitAndJumpClownfish) prepareOrderingLocked(state *component.LeaderCommitState, candidate string) (component.LeaderCommitPlan, error) {
	leader := func(round int) string { return GetCBCName(round, c.GetAnchor(round)) }
	c.ensureOrderingAvailableLocked()
	return state.PrepareAvailable(candidate, c.orderingAvailable, leader)
}

func (c *CommitAndJumpClownfish) CommitAnchor(name string, proposal component.Proposal) {
	// Serialize publication in graph order.
	c.publishLock.Lock()
	defer c.publishLock.Unlock()
	c.Lock.Lock()
	c.Ordering.Request(name)
	var descriptors []component.CommitDescriptor
	roundOf := func(name string) int { _, round, _, _ := ExtractName(name); return round }
	for _, candidate := range c.Ordering.PendingNames(roundOf) {
		if roundOf(candidate) <= c.Ordering.Frontier {
			delete(c.Ordering.Pending, candidate)
			delete(c.Ordering.Blocked, candidate)
			continue
		}
		c.ensureOrderingAvailableLocked()
		if c.Ordering.Blocked[candidate] != "" && !c.orderingAvailable.Ready(candidate) {
			continue
		}
	retryOrderingPolicy:
		planPolicy := c.orderingAvailabilityPolicyLocked()
		plan, err := c.prepareOrderingLocked(c.Ordering, candidate)
		if err != nil {
			c.Ordering.Blocked[candidate] = err.Error()
			c.log.Printf("[COMMIT_BLOCKED] %s: %v", candidate, err)
			continue
		}
		// Keep publishLock while validating outside the graph lock.
		c.Lock.Unlock()
		var validationErr error
		if proposal != nil {
			for _, batch := range plan.Batches {
				for _, v := range batch.Vertices {
					if e := proposal.Validate(append([]byte(nil), v.Proposal...)); e != nil {
						validationErr = fmt.Errorf("invalid proposal %s: %w", v.Name, e)
						break
					}
				}
				if validationErr != nil {
					break
				}
			}
		}
		c.Lock.Lock()
		// Only a policy change invalidates the plan.
		if planPolicy != c.orderingAvailabilityPolicyLocked() {
			goto retryOrderingPolicy
		}
		if validationErr != nil {
			c.Ordering.Blocked[candidate] = validationErr.Error()
			c.log.Printf("[COMMIT_BLOCKED] %s: %v", candidate, validationErr)
			continue
		}
		graphCommitAt := time.Now()
		c.Ordering.Publish(plan)
		for _, batch := range plan.Batches {
			for _, v := range batch.Vertices {
				c.Ordering.Sequence++
				c.Graph.retireOrderedEdge(v.Name)
				descriptors = append(descriptors, component.CommitDescriptor{Seq: c.Ordering.Sequence, Protocol: clownfishProtocolLabel(c.tcMode, c.balancedBroadcast), Vertex: v.Name, Hash: cloneHash(v.Hash), Proposal: append([]byte(nil), v.Proposal...), Round: v.Round, Source: v.Source, DecisionAt: graphCommitAt})
			}
		}
	}
	for pending := range c.Ordering.Pending {
		if roundOf(pending) <= c.Ordering.Frontier {
			delete(c.Ordering.Pending, pending)
			delete(c.Ordering.Blocked, pending)
		}
	}
	c.Lock.Unlock()
	if observer, ok := proposal.(component.DirectPayloadObserver); ok {
		for _, d := range descriptors {
			observer.GraphCommitted(d.Vertex, cloneHash(d.Hash), d.Round, d.Source, d.DecisionAt)
		}
	}
	for _, d := range descriptors {
		c.log.Println("[INFO] commit", d.Vertex)
		c.commitPublisher.Publish(proposal, d)
	}
}

func (c *CommitAndJumpClownfish) SetCensorship(cfg byzantine.Config) {
	c.Lock.Lock()
	defer c.Lock.Unlock()
	c.censorship = cfg.Clone()
}

// A newer available leader can replace a pending FastVote target.
func (c *CommitAndJumpClownfish) fastVoteEdgeAvailableLocked(view int) bool {
	if c.fastVoteLeaderRound == 0 || c.censorship.IsByzantine(c.selfID) {
		return true
	}
	for r := view - 1; r >= c.fastVoteLeaderRound; r-- {
		if !c.SentNoVote[r] && c.roundLeaderReadyLocked(r) {
			return true
		}
	}
	return false
}

func (c *CommitAndJumpClownfish) coversFastVoteLocked(ref *NodeRef) bool {
	if c.fastVoteLeaderRound == 0 {
		return true
	}
	if ref == nil {
		return false
	}
	_, round, _, _ := ExtractName(ref.NodeId)
	return round >= c.fastVoteLeaderRound
}

func (c *CommitAndJumpClownfish) legalLeaderEdgeLocked(view int) *NodeRef {
	c.syncCertifiedLeaderLocked()
	floor := c.votedLeaderRound
	if floor < 1 {
		floor = 1
	}
	var voted *NodeRef
	bestRound := 0
	if ref := c.votedLeaderRef; ref != nil {
		_, r, p, _ := ExtractName(ref.NodeId)
		if r >= floor && r < view && p == c.GetAnchor(r) && !c.SentNoVote[r] && c.availableRefLocked(ref) {
			voted = ref
			bestRound = r
		}
	}
	ref := c.Graph.LastLeader
	if ref != nil {
		_, r, p, _ := ExtractName(ref.NodeId)
		if r >= floor && r >= bestRound && r < view && p == c.GetAnchor(r) && !c.SentNoVote[r] && c.availableRefLocked(ref) {
			return cloneNodeRef(ref)
		}
	}
	// Use the last voted leader round as the lower bound.
	for r := view - 1; r >= floor && r > bestRound; r-- {
		if !c.SentNoVote[r] {
			if ref := c.certifiedLeaderRefLocked(r); ref != nil && c.availableRefLocked(ref) {
				return ref
			}
		}
	}
	return cloneNodeRef(voted)
}

func (c *CommitAndJumpClownfish) selectLeaderEdgeWithReasonLocked(view, self int) (*NodeRef, string) {
	if !c.censorship.IsByzantine(self) {
		return c.legalLeaderEdgeLocked(view), ""
	}
	return c.targetedLeaderEdgeLocked(view)
}

func (c *CommitAndJumpClownfish) selectLeaderEdgeLocked(view, self int) *NodeRef {
	ref, _ := c.selectLeaderEdgeWithReasonLocked(view, self)
	return ref
}

func (c *CommitAndJumpClownfish) selectStrongReferencesLocked(refs []*NodeRef, mandatory string, q int) []*NodeRef {
	selected := make([]*NodeRef, 0, q)
	seen := map[string]bool{}
	add := func(ref *NodeRef) {
		if ref != nil && !seen[ref.NodeId] && len(selected) < q {
			selected = append(selected, cloneNodeRef(ref))
			seen[ref.NodeId] = true
		}
	}
	for _, ref := range refs {
		if ref.NodeId == mandatory {
			add(ref)
		}
	}
	for _, ref := range refs {
		_, _, p, _ := ExtractName(ref.NodeId)
		if !c.censorship.IsTarget(p) {
			add(ref)
		}
	}
	for _, ref := range refs {
		add(ref)
	}
	return selected
}

func (c *CommitAndJumpClownfish) setSelfEdgesLocked(node *NodeClownfish, view, self int) {
	limit := c.dataEdgePolicyLocked().SelfCap
	// B keeps the same data edges in the attack and its control.
	if !c.censorship.IsHonestRole(self) {
		limit = 1
	}
	c.Graph.selectSelfEdges(node, view, self, c.CommittedNode, limit)
}

func clownfishNodeHasCompleteBody(node *NodeClownfish) bool {
	return node != nil && len(node.Proposal) == node.ProposalSize && ((node.ProposalSize == 0 && len(node.ProposalHash) == 0) || (node.ProposalSize > 0 && hashTools.Sha256(node.Proposal).Equal(node.ProposalHash)))
}

func (c *CommitAndJumpClownfish) ProposalReady(view int) bool {
	c.Lock.Lock()
	defer c.Lock.Unlock()
	if view == 1 {
		return true
	}
	if c.censorship.IsByzantine(c.selfID) {
		ref, _ := c.targetedLeaderEdgeLocked(view)
		if ref == nil {
			return false
		}
	}
	if !c.fastVoteEdgeAvailableLocked(view) {
		return false
	}
	if c.selfID != c.GetAnchor(view) {
		return true
	}
	if !c.controlQuorumLocked(view - 1) {
		return false
	}
	return c.roundLeaderReadyLocked(view-1) || c.NVCs[view-1] != nil
}

func (c *CommitAndJumpClownfish) HasSentProposal(round int) bool {
	c.Lock.RLock()
	defer c.Lock.RUnlock()
	return c.sentProposals[round]
}

// controlRefsLocked returns certified references with available ancestry.
func (c *CommitAndJumpClownfish) controlRefsLocked(round int) []*NodeRef {
	qcs := c.certStore.GetVerifiedRound(round, c.n)
	refs := make([]*NodeRef, 0, len(qcs))
	for _, qc := range qcs {
		ref := NewNodeRef(qc.NodeId, qc.NodeHash, qc)
		if c.availableRefLocked(ref) {
			refs = append(refs, ref)
		}
	}
	return refs
}

func (c *CommitAndJumpClownfish) controlQuorumLocked(round int) bool {
	return len(c.controlRefsLocked(round)) >= c.n-c.f
}

func (c *CommitAndJumpClownfish) certifiedLeaderRefLocked(round int) *NodeRef {
	name := GetCBCName(round, c.GetAnchor(round))
	if qc, ok := c.certStore.GetVerifiedInstance(name); ok {
		return NewNodeRef(qc.NodeId, qc.NodeHash, qc)
	}
	return nil
}

func (c *CommitAndJumpClownfish) leaderKnownLocked(round int) bool {
	return c.certifiedLeaderRefLocked(round) != nil
}

func (c *CommitAndJumpClownfish) HasCertifiedLeader(round int) bool {
	c.Lock.RLock()
	defer c.Lock.RUnlock()
	return c.leaderKnownLocked(round)
}

func (c *CommitAndJumpClownfish) syncCertifiedLeaderLocked() {
	for r := c.certStore.HighestVerifiedRound(); r > c.Graph.LastLeaderRound; r-- {
		if ref := c.certifiedLeaderRefLocked(r); ref != nil {
			c.Graph.LastLeaderRound = r
			if !c.SentNoVote[r] {
				c.Graph.LastLeader = ref
			} else {
				c.Graph.LastLeader = nil
			}
			return
		}
	}
}

func validateNodeQCScope(qc *QC, sign *thressign.ThresSignContext) error {
	if qc == nil || sign == nil || sign.AuthContext() == nil {
		return errors.New("QC epoch/domain mismatch")
	}
	return nil
}

func (c *CommitAndJumpClownfish) hasCertifiedBodyLocked(name string) bool {
	qc, ok := c.certStore.GetVerifiedInstance(name)
	return ok && c.certStore.HasVerifiedBody(name, qc.NodeHash)
}

// Availability requires complete bodies throughout the ancestry.
func (c *CommitAndJumpClownfish) availableRefLocked(ref *NodeRef) bool {
	if ref == nil {
		return false
	}
	return c.orderingAvailable != nil && c.orderingPolicy == c.orderingAvailabilityPolicyLocked() &&
		c.orderingAvailable.Ready(ref.NodeId) && c.orderingAvailable.HasCandidate(ref.NodeId, ref.NodeHash)
}

func (c *CommitAndJumpClownfish) roundLeaderReadyLocked(round int) bool {
	ref := c.certifiedLeaderRefLocked(round)
	return ref != nil && c.availableRefLocked(ref)
}

func (c *CommitAndJumpClownfish) availableStrongReferencesLocked(refs []*NodeRef, mandatory string) []*NodeRef {
	// Keep all eligible parents, with the required leader first.
	selected := make([]*NodeRef, 0, len(refs))
	for _, ref := range refs {
		if ref.NodeId == mandatory {
			selected = append(selected, cloneNodeRef(ref))
			break
		}
	}
	for _, ref := range refs {
		if ref.NodeId != mandatory {
			selected = append(selected, cloneNodeRef(ref))
		}
	}
	return selected
}
