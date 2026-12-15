package dag

import (
	"bytes"
	"container/heap"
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

type NodeSailfishHead struct {
	StrongEdge []*NodeRef
	WeakEdge   []*NodeRef
	TC         *QCBase
	NVC        *QCBase
}

func (n *NodeSailfishHead) GetEdge() []*NodeRef {
	edges := make([]*NodeRef, 0, len(n.StrongEdge)+len(n.WeakEdge))
	edges = append(edges, n.StrongEdge...)
	edges = append(edges, n.WeakEdge...)
	return edges
}

func (n *NodeSailfishHead) GetEdgeName() []string {
	edges := n.GetEdge()
	edgeNames := make([]string, 0)
	for _, nr := range edges {
		edgeNames = append(edgeNames, nr.NodeId)
	}
	return edgeNames
}

type NodeSailfish struct {
	DefaultNode
	NodeSailfishHead
	Proposal     []byte
	ProposalHash hashTools.Hash
	ProposalSize int
}

func newNodeSailfish(strongEdge []*NodeRef, weakEdge []*NodeRef, tc *QCBase, nvc *QCBase, proposal []byte) *NodeSailfish {
	proposalHash := hashTools.Hash(nil)
	if len(proposal) > 0 {
		proposalHash = hashTools.Sha256(proposal)
	}
	return &NodeSailfish{
		NodeSailfishHead: NodeSailfishHead{
			StrongEdge: strongEdge,
			WeakEdge:   weakEdge,
			TC:         tc,
			NVC:        nvc,
		},
		Proposal:     proposal,
		ProposalHash: proposalHash,
		ProposalSize: len(proposal),
	}
}

type nodeSailfishHashView struct {
	NodeSailfishHead
	ProposalHash hashTools.Hash
	ProposalSize int
}

func canonicalNodeRefsForHash(refs []*NodeRef) []*NodeRef {
	if len(refs) == 0 {
		return nil
	}
	return refs
}

func canonicalNodeSailfishHeadForHash(head NodeSailfishHead) NodeSailfishHead {
	head.StrongEdge = canonicalNodeRefsForHash(head.StrongEdge)
	head.WeakEdge = canonicalNodeRefsForHash(head.WeakEdge)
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

func encodeNodeSailfishHashView(n *NodeSailfish) []byte {
	head := canonicalNodeSailfishHeadForHash(n.NodeSailfishHead)
	buf := bytes.NewBuffer(make([]byte, 0, 256))
	writeNodeRefListCanonical(buf, head.StrongEdge)
	writeNodeRefListCanonical(buf, head.WeakEdge)
	writeQCBaseCanonical(buf, head.TC)
	writeQCBaseCanonical(buf, head.NVC)
	writeBytesWithLen(buf, n.ProposalHash)
	var sizeBuf [8]byte
	binary.BigEndian.PutUint64(sizeBuf[:], uint64(n.ProposalSize))
	buf.Write(sizeBuf[:])
	return buf.Bytes()
}

func (n *NodeSailfish) Clone() *NodeSailfish {
	if n == nil {
		return nil
	}
	return &NodeSailfish{
		NodeSailfishHead: NodeSailfishHead{
			StrongEdge: cloneNodeRefs(n.StrongEdge),
			WeakEdge:   cloneNodeRefs(n.WeakEdge),
			TC:         cloneQCBase(n.TC),
			NVC:        cloneQCBase(n.NVC),
		},
		Proposal:     append([]byte(nil), n.Proposal...),
		ProposalHash: cloneHash(n.ProposalHash),
		ProposalSize: n.ProposalSize,
	}
}

func LoadNodeSailfishFromDatabase(database component.Database, nodeHash hashTools.Hash) (*NodeSailfish, error) {
	var node NodeSailfish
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

func (n *NodeSailfish) Hash() hashTools.Hash {
	if len(n.ProposalHash) == 0 && len(n.Proposal) > 0 {
		n.ProposalHash = hashTools.Sha256(n.Proposal)
	}
	if n.ProposalSize == 0 && len(n.Proposal) > 0 {
		n.ProposalSize = len(n.Proposal)
	}
	return hashTools.Sha256(encodeNodeSailfishHashView(n))
}

func (n *NodeSailfish) HeaderOnly() *NodeSailfish {
	if len(n.ProposalHash) == 0 && len(n.Proposal) > 0 {
		n.ProposalHash = hashTools.Sha256(n.Proposal)
	}
	if n.ProposalSize == 0 && len(n.Proposal) > 0 {
		n.ProposalSize = len(n.Proposal)
	}
	return &NodeSailfish{
		NodeSailfishHead: NodeSailfishHead{
			StrongEdge: cloneNodeRefs(n.StrongEdge),
			WeakEdge:   cloneNodeRefs(n.WeakEdge),
			TC:         cloneQCBase(n.TC),
			NVC:        cloneQCBase(n.NVC),
		},
		Proposal:     nil,
		ProposalHash: cloneHash(n.ProposalHash),
		ProposalSize: n.ProposalSize,
	}
}

func nodeHasCompleteBody(node *NodeSailfish) bool {
	if node == nil || len(node.Proposal) != node.ProposalSize {
		return false
	}
	if node.ProposalSize == 0 {
		return len(node.ProposalHash) == 0
	}
	return hashTools.Sha256(node.Proposal).Equal(node.ProposalHash)
}

func (n *NodeSailfish) HasInlineProposal() bool {
	return len(n.Proposal) > 0
}

func (n *NodeSailfish) GetNodeRef(nodeId string, cert *QC) *NodeRef {
	return &NodeRef{
		NodeId:   nodeId,
		NodeHash: n.Hash(),
		Cert:     cloneQC(cert),
	}
}

func (n *NodeSailfish) GetNodeDigest(nodeId string, cert *QC) *NodeSailfishDigest {
	return &NodeSailfishDigest{
		NodeSailfishHead: NodeSailfishHead{
			StrongEdge: cloneNodeRefs(n.StrongEdge),
			WeakEdge:   cloneNodeRefs(n.WeakEdge),
			TC:         cloneQCBase(n.TC),
			NVC:        cloneQCBase(n.NVC),
		},
		NodeRef: *n.GetNodeRef(nodeId, cert),
	}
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
		return errors.New("certified reference: missing cert")
	}
	kind, round, source, err := ExtractName(nodeId)
	if err != nil || kind != "cbc" || round < 1 || source < 0 || GetCBCName(round, source) != nodeId {
		return errors.New("certified reference: invalid instance")
	}
	if cert.NodeId != nodeId {
		return fmt.Errorf("certified reference: node id mismatch")
	}
	if !cert.NodeHash.Equal(nodeHash) {
		return fmt.Errorf("certified reference: node hash mismatch")
	}
	if len(cert.QC) == 0 {
		return errors.New("certified reference: empty cert signature")
	}
	return nil
}

func ValidateNodeQC(nodeId string, nodeHash hashTools.Hash, cert *QC, thresSign *thressign.ThresSignContext) error {
	if err := validateNodeQCMetadata(nodeId, nodeHash, cert); err != nil {
		return err
	}
	if thresSign != nil && thresSign.CBC != nil {
		_, _, source, _ := ExtractName(nodeId)
		if source >= thresSign.CBC.Committee().N {
			return errors.New("certified reference: source outside committee")
		}
	}
	if thresSign == nil {
		return errors.New("certified reference: missing verifier")
	}
	if err := thresSign.VerifyFor(CBCDomain, cert.MessageBaseBytes(), cert.QC); err != nil {
		return fmt.Errorf("certified reference: invalid cert signature: %w", err)
	}
	return nil
}

func ValidateNodeRef(ref *NodeRef, thresSign *thressign.ThresSignContext, certStore *VerifiedCertStore) error {
	if ref == nil {
		return errors.New("certified reference: nil ref")
	}
	if err := validateNodeQCMetadata(ref.NodeId, ref.NodeHash, ref.Cert); err != nil {
		return err
	}
	if certStore != nil && !certStore.bindVerifier(thresSign) {
		return errors.New("certified reference: verification context mismatch")
	}
	if certStore.matches(ref.Cert, thresSign) {
		trusted, _ := certStore.GetVerifiedQC(ref.NodeId, ref.NodeHash)
		// Use the signature bytes from the verified cache entry.
		certStore.installReference(trusted)
		return nil
	}
	err := ValidateNodeQC(ref.NodeId, ref.NodeHash, ref.Cert, thresSign)
	if err != nil {
		return err
	}
	if certStore != nil {
		certStore.MarkVerifiedQC(ref.Cert)
		if !certStore.matches(ref.Cert, thresSign) {
			return errors.New("certified reference: conflicting certified instance")
		}
		certStore.installReference(ref.Cert)
	}
	return nil
}

func ValidateNodeRefNoCache(ref *NodeRef, thresSign *thressign.ThresSignContext) error {
	if ref == nil {
		return errors.New("certified reference: nil ref")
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

func ValidateNodeSailfishRefs(node *NodeSailfish, thresSign *thressign.ThresSignContext, certStore *VerifiedCertStore) error {
	if node == nil {
		return nil
	}
	if err := ValidateNodeRefs(node.StrongEdge, thresSign, certStore); err != nil {
		return err
	}
	return ValidateNodeRefs(node.WeakEdge, thresSign, certStore)
}

func validateNodeSailfishHash(nodeHash hashTools.Hash, node *NodeSailfish) (hashTools.Hash, error) {
	if node == nil {
		return nil, errors.New("node: missing node")
	}
	actualHash := node.Hash()
	if len(nodeHash) == 0 {
		return actualHash, nil
	}
	if !nodeHash.Equal(actualHash) {
		return nil, fmt.Errorf("node hash mismatch")
	}
	return nodeHash, nil
}

type NodeSailfishDigest struct {
	NodeSailfishHead
	NodeRef
}

type MinHeap []*NodeRef

func (h MinHeap) Len() int { return len(h) }
func (h MinHeap) Less(i, j int) bool {
	_, viewI, _, _ := ExtractName(h[i].NodeId)
	_, viewJ, _, _ := ExtractName(h[j].NodeId)
	return viewI < viewJ
}

func (h MinHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }

func (h *MinHeap) Push(x interface{}) {
	*h = append(*h, x.(*NodeRef))
}

func (h *MinHeap) Pop() interface{} {
	old := *h
	n := len(old)
	x := old[n-1]
	*h = old[0 : n-1]
	return x
}

func (h *MinHeap) GetFirst() *NodeRef {
	old := *h
	return old[0]
}

type GraphSailfish struct {
	N int //num of node per view
	GraphBase
	NodeDigests         map[string]*NodeSailfishDigest
	Node                map[string]*NodeSailfish
	NodeQCs             map[string]*QC
	FirstMsgSeen        map[string]bool
	FirstMsgCountByView map[int]int
	SeenCountByView     map[int]int
	SeenNodeNamesByView map[int][]string
	SeenNodeRefsByView  map[int][]*NodeRef
	votes               component.LeaderVotes
	leaderSelection     string
	anchorNames         map[int]string
	voteWitnesses       map[string]map[string]bool
	seenIndexed         map[string]bool
	voteIndexed         map[string]bool
	oldestAvailable     component.OldestCandidates
	edgeAvailable       map[string]bool
	edgeOrdered         map[string]bool
	LastWeakSelection   component.EdgeSelectionWork
}

func NewGraphSailfish(n int, logLevel int, logger *log.Logger) *GraphSailfish {
	h := &MinHeap{}
	heap.Init(h)
	return &GraphSailfish{
		N:           n,
		GraphBase:   *NewGraphBase(n, logLevel, logger),
		NodeDigests: make(map[string]*NodeSailfishDigest),
		Node:        make(map[string]*NodeSailfish),
		NodeQCs:     make(map[string]*QC),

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

func (g *GraphSailfish) indexSeenNode(name string) {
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
func (g *GraphSailfish) anchorName(round int) string {
	if name := g.anchorNames[round]; name != "" {
		return name
	}
	name := GetCBCName(round, LeaderForView(round, g.N, g.leaderSelection))
	g.anchorNames[round] = name
	return name
}

func (g *GraphSailfish) OrdinaryVoteCount(round int, target string) int {
	return g.votes.Counts(round, target).Ordinary
}

func (g *GraphSailfish) recordVoteWitnesses(name string, refs []*NodeRef, round, source int) {
	if g.logLevel <= 4 {
		return
	}
	targets := make(map[string]bool, len(refs))
	for _, ref := range refs {
		if ref != nil {
			targets[ref.NodeId] = true
		}
	}
	if g.voteWitnesses == nil {
		g.voteWitnesses = make(map[string]map[string]bool)
	}
	g.voteWitnesses[name] = targets
}

func (g *GraphSailfish) recordOrdinaryVote(name string, node *NodeSailfish) *NodeRef {
	if g.voteIndexed[name] {
		return nil
	}
	kind, round, source, err := ExtractName(name)
	if err != nil || kind != "cbc" || round < 1 || source < 0 || source >= g.N || name != GetCBCName(round, source) {
		return nil
	}
	g.voteIndexed[name] = true
	if round < 2 {
		return nil
	}
	target := g.anchorName(round - 1)
	var leaderRef *NodeRef
	for _, ref := range node.StrongEdge {
		if ref == nil || ref.NodeId != target {
			continue
		}
		change := g.votes.RecordOrdinary(round, target, source)
		if change.Added {
			leaderRef = ref
		}
		break
	}
	g.recordVoteWitnesses(name, node.StrongEdge, round, source)
	return leaderRef
}

func (g *GraphSailfish) indexFirstMessage(name string) {
	if g.FirstMsgSeen[name] {
		return
	}
	_, view, _, _ := ExtractName(name)
	g.FirstMsgSeen[name] = true
	g.FirstMsgCountByView[view]++
}

func (g *GraphSailfish) HasEnoughNodes(view int, n int, threshold int) bool {
	return g.SeenCountByView[view] >= threshold
}

func (g *GraphSailfish) HasEnoughFirstMessages(view int, threshold int) bool {
	return g.FirstMsgCountByView[view] >= threshold
}

func (g *GraphSailfish) HasEnoughVoteTo(name string, view int, n int, threshold int) bool {
	return g.votes.Counts(view, name).Effective >= threshold
}

func (g *GraphSailfish) GetFMVPerView(view int, n int) map[string]map[string]bool {
	result := make(map[string]map[string]bool)
	for _, name := range g.SeenNodeNamesByView[view] {
		if fmv, ok := g.voteWitnesses[name]; ok {
			result[name] = fmv
		}
	}
	return result
}

func (g *GraphSailfish) GetNodeRefPerView(view int, n int) []*NodeRef {
	result := make([]*NodeRef, 0, len(g.SeenNodeRefsByView[view]))
	for _, ref := range g.SeenNodeRefsByView[view] {
		result = append(result, cloneNodeRef(ref))
	}
	return result
}

func (g *GraphSailfish) GetNonAnchorNodeRefPerView(view int, n int, anchor int) []*NodeRef {
	result := make([]*NodeRef, 0)
	for _, nodeRef := range g.SeenNodeRefsByView[view] {
		_, _, proposer, _ := ExtractName(nodeRef.NodeId)
		if proposer != anchor {
			result = append(result, cloneNodeRef(nodeRef))
		}
	}
	return result
}

func (g *GraphSailfish) SelectWeakEdges(strongEdges []*NodeRef, round int, limit int) []*NodeRef {
	return g.selectWeakEdges(strongEdges, round, limit, byzantine.Config{}, -1)
}

// Skipped targets leave the weak-edge budget intact.
func (g *GraphSailfish) selectWeakEdges(strongEdges []*NodeRef, round int, limit int, censorship byzantine.Config, proposer int) []*NodeRef {
	g.LastWeakSelection = component.EdgeSelectionWork{}
	if limit <= 0 || !g.oldestAvailable.HasThrough(round-2) {
		return nil
	}
	weakEdges := make([]*NodeRef, 0, limit)
	coverage := &dataEdgeCoverage{visited: make(map[string]bool)}
	g.coverDataEdges(strongEdges, coverage)
	g.oldestAvailable.Range(round-2, func(candidate component.OldestCandidate) bool {
		coverage.work.Candidates++
		if censorship.Enabled && censorship.IsByzantine(proposer) && censorship.IsTarget(candidate.Source) {
			return true
		}
		if !coverage.visited[candidate.Name] {
			ref := cloneNodeRef(&g.NodeDigests[candidate.Name].NodeRef)
			weakEdges = append(weakEdges, ref)
			if len(weakEdges) == limit {
				return false
			}
			g.coverDataEdges([]*NodeRef{ref}, coverage)
		}
		return true
	})
	g.LastWeakSelection = coverage.work
	return weakEdges
}

type dataEdgeCoverage struct {
	visited map[string]bool
	stack   []*NodeRef
	work    component.EdgeSelectionWork
}

// Only data traversal may stop at ordered vertices.
func (g *GraphSailfish) coverDataEdges(refs []*NodeRef, coverage *dataEdgeCoverage) {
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
		// Mark a name visited only after checking its hash.
		coverage.visited[ref.NodeId] = true
		coverage.work.Nodes++
		if g.edgeOrdered[ref.NodeId] || !g.edgeAvailable[ref.NodeId] {
			continue
		}
		if node := g.Node[ref.NodeId]; node != nil {
			coverage.work.Edges += uint64(len(node.StrongEdge) + len(node.WeakEdge))
			coverage.stack = append(coverage.stack, node.StrongEdge...)
			coverage.stack = append(coverage.stack, node.WeakEdge...)
		}
	}
}

// Called only after original authenticated full-body/ancestry admission.
func (g *GraphSailfish) indexEdgeAvailable(name string) {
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
	}
}

func (g *GraphSailfish) retireOrderedEdge(name string) {
	g.edgeOrdered[name] = true
	g.oldestAvailable.Remove(name)
}

func (g *GraphSailfish) resetEdgeAvailability() {
	g.oldestAvailable = component.OldestCandidates{}
	g.edgeAvailable = make(map[string]bool)
}

func (g *GraphSailfish) StoreNodeDigest(node *NodeSailfish, nodeHash hashTools.Hash, name string, qc *QC) {
	g.storeFrozenNodeDigest(node.Clone(), nodeHash, name, qc)
}

func (g *GraphSailfish) storeFrozenNodeDigest(node *NodeSailfish, nodeHash hashTools.Hash, name string, qc *QC) {
	if _, exists := g.NodeDigests[name]; !exists {
		g.NodeQCs[name] = cloneQC(qc)
		g.NodeDigests[name] = node.GetNodeDigest(name, qc)
		g.NodeDigests[name].NodeHash = cloneHash(nodeHash)
		g.Node[name] = node
	}
}

func (g *GraphSailfish) AddNodeAndItsEdge(node *NodeSailfish, nodeHash hashTools.Hash, name string, qc *QC) []string {
	return g.addFrozenNodeAndItsEdge(node.Clone(), nodeHash, name, qc)
}

func (g *GraphSailfish) addFrozenNodeAndItsEdge(node *NodeSailfish, nodeHash hashTools.Hash, name string, qc *QC) []string {
	var updatedNode []string
	if existing, exists := g.NodeDigests[name]; exists {
		current := g.Node[name]
		if bytes.Equal(existing.NodeHash, nodeHash) && node != nil && (current == nil || len(current.Proposal) != current.ProposalSize) && len(node.Proposal) == node.ProposalSize && (len(node.Proposal) == 0 || bytes.Equal(hashTools.Sha256(node.Proposal), node.ProposalHash)) {
			g.Node[name] = node
			return []string{name}
		}
		return updatedNode
	} else {
		g.storeFrozenNodeDigest(node, nodeHash, name, qc)
		edgeNames := node.GetEdgeName()
		var onFirstSeen func(string)
		updatedNode = g.GraphBase.addNodeName(name, edgeNames, onFirstSeen)
		for _, updatedName := range updatedNode {
			g.indexSeenNode(updatedName)
		}

		return updatedNode
	}
}

func (g *GraphSailfish) AddFirstMsgVote(fmv *NodeSailfish, name string) *NodeRef {
	g.indexFirstMessage(name)
	return g.recordOrdinaryVote(name, fmv)
}

type CommitAndJumpSailfish struct {
	firstCommitKind map[string]string
	evidenceReady   map[string]bool
	censorship      byzantine.Config
	selfID          int
	SentNoVote      map[int]bool
	SentVote        map[int]bool
	Lock            sync.RWMutex
	Graph           *GraphSailfish
	TCs             map[int]*QCBase
	NVCs            map[int]*QCBase
	CommitAnchorBase
	publishLock       sync.Mutex
	commitPublisher   component.OrderedCommitPublisher
	orderingAvailable *component.AvailableOrderingView
	orderingPolicy    orderingAvailabilityPolicy
	JumpCase          map[int]int //1 leader or 2 tc
	database          component.Database
	thresSign         *thressign.ThresSignContext
	certStore         *VerifiedCertStore
	validatedRefNode  map[validationKey]struct{}
	validatedNodeQC   map[validationKey]struct{}
	leaderSelection   string
	n                 int
	f                 int
	logLevel          int
	log               *log.Logger
}

type validationKey struct {
	nodeID   string
	nodeHash string
}

func newValidationKey(nodeID string, nodeHash hashTools.Hash) validationKey {
	return validationKey{nodeID: nodeID, nodeHash: string(nodeHash)}
}

func NewCommitAndJumpSailfish(n, f int, database component.Database, thresSign *thressign.ThresSignContext, certStore *VerifiedCertStore, logger *log.Logger, logLevel int) *CommitAndJumpSailfish {
	if certStore == nil {
		certStore = NewVerifiedCertStore()
	}
	certStore.bindVerifier(thresSign)
	certStore.setCommittee(n)
	return &CommitAndJumpSailfish{
		SentNoVote: make(map[int]bool), SentVote: make(map[int]bool), selfID: -1,
		Graph:            NewGraphSailfish(n, logLevel, logger),
		TCs:              make(map[int]*QCBase),
		NVCs:             make(map[int]*QCBase),
		CommitAnchorBase: *NewCommitAnchorBase(logLevel, logger),
		JumpCase:         make(map[int]int),
		database:         database,
		thresSign:        thresSign,
		certStore:        certStore,
		validatedRefNode: make(map[validationKey]struct{}),
		validatedNodeQC:  make(map[validationKey]struct{}),
		leaderSelection:  component.LeaderSelectionDefault,
		n:                n,
		f:                f,
		logLevel:         logLevel,
		log:              logger,
	}
}

func (c *CommitAndJumpSailfish) SetLeaderSelectionMode(mode string) {
	c.Lock.Lock()
	defer c.Lock.Unlock()
	c.leaderSelection = component.NormalizeLeaderSelectionMode(mode)
	if c.Graph.leaderSelection != c.leaderSelection {
		c.Graph.leaderSelection = c.leaderSelection
		clear(c.Graph.anchorNames)
	}
}

func (c *CommitAndJumpSailfish) AddNode(name string, nodeHash hashTools.Hash, node *NodeSailfish, qc *QC) ([]string, error) {
	return c.addNode(name, nodeHash, node, qc, false)
}

// addFrozenNode verifies the CBC snapshot independently.
func (c *CommitAndJumpSailfish) addFrozenNode(name string, node *NodeSailfish, qc *QC) ([]string, error) {
	return c.addNode(name, nil, node, qc, true)
}

func (c *CommitAndJumpSailfish) addNode(name string, nodeHash hashTools.Hash, node *NodeSailfish, qc *QC, frozen bool) ([]string, error) {
	c.Lock.Lock()
	defer c.Lock.Unlock()
	if node == nil {
		var err error
		node, err = LoadNodeSailfishFromDatabase(c.database, nodeHash)
		if err != nil {
			log.Println(err)
			return nil, err
		}
	}
	if err := c.validateEmbeddedRecovery(name, node); err != nil {
		return nil, err
	}
	if c.censorship.Enabled {
		if err := validateSailfishVertex(name, node, c.n, c.f, c.leaderSelection, true); err != nil {
			return nil, err
		}
	}
	var err error
	nodeHash, err = validateNodeSailfishHash(nodeHash, node)
	if err != nil {
		return nil, err
	}
	if previous := c.Graph.NodeDigests[name]; previous != nil && !bytes.Equal(previous.NodeHash, nodeHash) {
		return nil, fmt.Errorf("conflicting certified vertex instance %s", name)
	}
	// Detach caller-owned data before admission.
	if !frozen {
		node = node.Clone()
	}
	key := newValidationKey(name, nodeHash)
	if err := validateNodeQCMetadata(name, nodeHash, qc); err != nil {
		return nil, err
	}
	_, _, source, _ := ExtractName(name)
	if source >= c.n {
		return nil, errors.New("certified reference: source outside committee")
	}
	// Verify the QC independently on first graph admission.
	_, graphVerified := c.validatedNodeQC[key]
	if !graphVerified || !c.certStore.matches(qc, c.thresSign) {
		if err := ValidateNodeQC(name, nodeHash, qc, c.thresSign); err != nil {
			return nil, err
		}
		c.certStore.MarkVerifiedQC(qc)
		if !c.certStore.matches(qc, c.thresSign) {
			return nil, errors.New("conflicting certified instance")
		}
	}
	c.validatedNodeQC[key] = struct{}{}
	if _, ok := c.validatedRefNode[key]; !ok {
		if err := ValidateNodeSailfishRefs(node, c.thresSign, c.certStore); err != nil {
			return nil, err
		}
		c.validatedRefNode[key] = struct{}{}
	}
	completeBody := nodeHasCompleteBody(node)
	if !completeBody {
		return nil, nil
	}
	if completeBody {
		c.certStore.markBodyPresent(name, nodeHash)
	}
	c.installEmbeddedRecoveryLocked(name, node)
	if !c.Graph.voteIndexed[name] {
		c.Graph.recordOrdinaryVote(name, node)
	}
	updated := c.Graph.addFrozenNodeAndItsEdge(node, nodeHash, name, qc)
	c.admitOrderingAvailableLocked(name)
	for _, available := range updated {
		if c.orderingAvailable.Ready(available) {
			c.Graph.indexEdgeAvailable(available)
		}
	}
	return updated, nil
}

func (c *CommitAndJumpSailfish) AddFirstMsgVote(name string, nodeHash hashTools.Hash, node *NodeSailfish) error {
	c.Lock.Lock()
	defer c.Lock.Unlock()
	if node == nil {
		var err error
		node, err = LoadNodeSailfishFromDatabase(c.database, nodeHash)
		if err != nil {
			log.Println(err)
			return err
		}
		if c.logLevel > 2 {
			c.log.Println("[INFO] AddFirstMsgVote", node.Hash().String(), nodeHash.String())
			c.log.Println("[INFO] AddFirstMsgVote", name, len(node.StrongEdge), c.Graph.voteWitnesses[name])
		}
	}
	if err := c.validateEmbeddedRecovery(name, node); err != nil {
		return err
	}
	if c.censorship.Enabled {
		if err := validateSailfishVertex(name, node, c.n, c.f, c.leaderSelection, true); err != nil {
			return err
		}
	}
	var err error
	nodeHash, err = validateNodeSailfishHash(nodeHash, node)
	if err != nil {
		return err
	}
	key := newValidationKey(name, nodeHash)
	if _, ok := c.validatedRefNode[key]; !ok {
		if err := ValidateNodeSailfishRefs(node, c.thresSign, c.certStore); err != nil {
			return err
		}
		c.validatedRefNode[key] = struct{}{}
	}
	if nodeHasCompleteBody(node) {
		c.certStore.markBodyPresent(name, nodeHash)
	}
	c.installEmbeddedRecoveryLocked(name, node)
	c.Graph.AddFirstMsgVote(node, name)
	return nil
}

func (c *CommitAndJumpSailfish) AddTC(view int, tc *QCBase) {
	c.Lock.Lock()
	defer c.Lock.Unlock()
	if tc == nil || c.thresSign == nil || !bytes.Equal(tc.BaseBytes, []byte(GetTimeoutName(view))) || c.thresSign.VerifyRecoveryAt(tc.BaseBytes, tc.QC, "graph_add_tc", "") != nil {
		return
	}
	c.TCs[view] = cloneQCBase(tc)
}

func (c *CommitAndJumpSailfish) AddNVC(view int, nvc *QCBase) {
	c.Lock.Lock()
	defer c.Lock.Unlock()
	if nvc == nil || c.thresSign == nil || !bytes.Equal(nvc.BaseBytes, []byte(GetNovoteName(view))) || c.thresSign.VerifyRecoveryAt(nvc.BaseBytes, nvc.QC, "graph_add_nvc", "") != nil {
		return
	}
	c.NVCs[view] = cloneQCBase(nvc)
}

func (c *CommitAndJumpSailfish) CanJump(view int, curState *SailfishState) (bool, *SailfishState) {
	c.Lock.Lock()
	defer c.Lock.Unlock()
	if view < curState.view {
		return false, nil
	}
	flag1 := c.Graph.HasEnoughNodes(view, c.n, c.n-c.f)
	flag2 := c.readinessLeaderLocked(view)
	_, flag3 := c.TCs[view]
	// NoVote rules out a vote even if the LC arrives later.
	if flag1 && flag2 && !c.SentNoVote[view] {
		c.JumpCase[view+1] = 1
		return true, NewSailfishState(view+1, SF_PROPOSE)
	}
	if flag1 && flag3 {
		if c.NVCs[view] != nil {
			c.JumpCase[view+1] = 2
			return true, NewSailfishState(view+1, SF_PROPOSE)
		}
		if curState.sf_state != SF_NOVOTESENT {
			c.JumpCase[view+1] = 2
			return true, NewSailfishState(view, SF_NOVOTE)
		}
	}

	return false, nil
}

func (c *CommitAndJumpSailfish) CanCommit(view int) (bool, string) {
	return c.canCommit(view, false)
}

func (c *CommitAndJumpSailfish) canCommitForPublication(view int) (bool, string) {
	return c.canCommit(view, true)
}

func (c *CommitAndJumpSailfish) canCommit(view int, publication bool) (bool, string) {
	c.Lock.Lock()
	if publication && view <= c.Ordering.Frontier && len(c.Ordering.Pending) == 0 &&
		c.logLevel <= 4 {
		c.Lock.Unlock()
		return false, ""
	}
	anchorName := c.Graph.anchorName(view)
	if _, ok := c.Graph.SeeHistory[anchorName]; !ok {
		c.Lock.Unlock()
		return false, anchorName
	}
	result := c.Graph.HasEnoughVoteTo(anchorName, view+1, c.n, c.n-c.f)
	if c.logLevel > 4 {
		c.log.Println("[DEBUG] CanCommit", result, anchorName, c.Graph.GetFMVPerView(view+1, c.n))
	}
	c.Lock.Unlock()
	return result, anchorName
}

func (c *CommitAndJumpSailfish) GetAnchor(view int) int {
	a := LeaderForView(view, c.n, c.leaderSelection)
	return a
}

func (c *CommitAndJumpSailfish) GetNodeHead(view int) ([]*NodeRef, []*NodeRef, *QCBase, *QCBase) {
	node, err := c.BuildNode(view, c.selfID, nil)
	if err != nil {
		return nil, nil, nil, nil
	}
	return node.StrongEdge, node.WeakEdge, node.TC, node.NVC
}

func (c *CommitAndJumpSailfish) GetRoundTimeout(base time.Duration, view int) time.Duration {
	c.Lock.RLock()
	defer c.Lock.RUnlock()
	if c.JumpCase[view] == 2 {
		return base + time.Second
	}
	return base
}

func (c *CommitAndJumpSailfish) PrintGraph() map[string]map[string]bool {
	c.Lock.RLock()
	defer c.Lock.RUnlock()
	return c.Graph.AdjList
}

// orderingVertexLocked normalizes a verified body under the graph lock.
func (c *CommitAndJumpSailfish) orderingVertexLocked(name string) (component.OrderingVertex, error) {
	digest, node := c.Graph.NodeDigests[name], c.Graph.Node[name]
	if digest == nil || node == nil {
		return component.OrderingVertex{}, fmt.Errorf("missing authenticated body %s", name)
	}
	kind, round, source, err := ExtractName(name)
	if err != nil || kind != "cbc" || round < 1 || source < 0 || source >= c.n || GetCBCName(round, source) != name {
		return component.OrderingVertex{}, fmt.Errorf("invalid vertex instance %s", name)
	}
	if err := validateSailfishVertex(name, node, c.n, c.f, c.leaderSelection, true); err != nil {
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

func (c *CommitAndJumpSailfish) prepareOrderingLocked(state *component.LeaderCommitState, candidate string) (component.LeaderCommitPlan, error) {
	leader := func(round int) string { return GetCBCName(round, c.GetAnchor(round)) }
	c.ensureOrderingAvailableLocked()
	return state.PrepareAvailable(candidate, c.orderingAvailable, leader)
}

func (c *CommitAndJumpSailfish) CommitAnchor(name string, proposal component.Proposal) {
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
				descriptors = append(descriptors, component.CommitDescriptor{Seq: c.Ordering.Sequence, Protocol: "Sailfish", Vertex: v.Name, Hash: cloneHash(v.Hash), Proposal: append([]byte(nil), v.Proposal...), Round: v.Round, Source: v.Source, DecisionAt: graphCommitAt})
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

func (c *CommitAndJumpSailfish) readinessRefsLocked(round int) []*NodeRef {
	return c.Graph.GetNodeRefPerView(round, c.n)
}

func (c *CommitAndJumpSailfish) readinessLeaderLocked(round int) bool {
	return c.Graph.SeeHistory[GetCBCName(round, c.GetAnchor(round))]
}

func (c *CommitAndJumpSailfish) availableCountLocked(round int) int {
	return c.Graph.SeenCountByView[round]
}
