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
	if thresSign == nil {
		return errors.New("certified reference: missing verifier")
	}
	if err := thresSign.Verify(cert.MessageBaseBytes(), cert.QC); err != nil {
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
	NodeDigests           map[string]*NodeSailfishDigest
	Node                  map[string]*NodeSailfish
	NodeQCs               map[string]*QC
	FirstMsgVote          map[string]map[string]bool
	FirstMsgSeen          map[string]bool
	FirstMsgCountByView   map[int]int
	SeenCountByView       map[int]int
	SeenNodeNamesByView   map[int][]string
	SeenNodeRefsByView    map[int][]*NodeRef
	VoteCountByViewTarget map[int]map[string]int
	seenIndexed           map[string]bool
	voteIndexed           map[string]bool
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

		FirstMsgVote:          make(map[string]map[string]bool),
		FirstMsgSeen:          make(map[string]bool),
		FirstMsgCountByView:   make(map[int]int),
		SeenCountByView:       make(map[int]int),
		SeenNodeNamesByView:   make(map[int][]string),
		SeenNodeRefsByView:    make(map[int][]*NodeRef),
		VoteCountByViewTarget: make(map[int]map[string]int),
		seenIndexed:           make(map[string]bool),
		voteIndexed:           make(map[string]bool),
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
	g.indexVotes(name)
}

func (g *GraphSailfish) indexVotes(name string) {
	if g.voteIndexed[name] {
		return
	}
	fmv, ok := g.FirstMsgVote[name]
	if !ok {
		return
	}
	_, view, _, _ := ExtractName(name)
	if _, ok := g.VoteCountByViewTarget[view]; !ok {
		g.VoteCountByViewTarget[view] = make(map[string]int)
	}
	for target := range fmv {
		g.VoteCountByViewTarget[view][target]++
	}
	g.voteIndexed[name] = true
}

func (g *GraphSailfish) recordVoteTargets(name string, targets []*NodeRef) {
	if _, ok := g.FirstMsgVote[name]; !ok {
		g.FirstMsgVote[name] = make(map[string]bool)
		for _, nr := range targets {
			if nr != nil {
				g.FirstMsgVote[name][nr.NodeId] = true
			}
		}
	}
	g.indexVotes(name)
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
	return g.VoteCountByViewTarget[view][name] >= threshold
}

func (g *GraphSailfish) GetFMVPerView(view int, n int) map[string]map[string]bool {
	result := make(map[string]map[string]bool)
	for _, name := range g.SeenNodeNamesByView[view] {
		if fmv, ok := g.FirstMsgVote[name]; ok {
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

func (g *GraphSailfish) reachableFromEdges(starts []*NodeRef) map[string]bool {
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

func (g *GraphSailfish) markReachableFrom(start *NodeRef, reachable map[string]bool) {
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

func (g *GraphSailfish) SelectWeakEdges(strongEdges []*NodeRef, round int, limit int) []*NodeRef {
	if limit <= 0 {
		return nil
	}
	weakEdges := make([]*NodeRef, 0, limit)
	reachable := g.reachableFromEdges(strongEdges)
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

func (g *GraphSailfish) StoreNodeDigest(node *NodeSailfish, nodeHash hashTools.Hash, name string, qc *QC) {
	if _, exists := g.NodeDigests[name]; !exists {
		g.NodeQCs[name] = cloneQC(qc)
		g.NodeDigests[name] = node.GetNodeDigest(name, qc)
		g.NodeDigests[name].NodeHash = nodeHash
		g.Node[name] = node
	}
}

func (g *GraphSailfish) AddNodeAndItsEdge(node *NodeSailfish, nodeHash hashTools.Hash, name string, qc *QC) []string {
	var updatedNode []string
	if _, exists := g.NodeDigests[name]; exists {
		return updatedNode
	} else {
		g.StoreNodeDigest(node, nodeHash, name, qc)
		edgeNames := node.GetEdgeName()
		updatedNode = g.AddNodeName(name, edgeNames)
		for _, updatedName := range updatedNode {
			g.indexSeenNode(updatedName)
		}

		return updatedNode
	}
}

func (g *GraphSailfish) AddFirstMsgVote(fmv *NodeSailfish, name string) {
	g.indexFirstMessage(name)
	g.recordVoteTargets(name, fmv.StrongEdge)
}

type CommitAndJumpSailfish struct {
	Lock  sync.RWMutex
	Graph *GraphSailfish
	TCs   map[int]*QCBase
	NVCs  map[int]map[int]*QCBase
	CommitAnchorBase
	JumpCase           map[int]int //1 leader or 2 tc
	database           component.Database
	thresSign          *thressign.ThresSignContext
	certStore          *VerifiedCertStore
	validatedRefNode   map[validationKey]struct{}
	validatedNodeQC    map[validationKey]struct{}
	leaderSelection    string
	multiLeaderCount   int
	committedRound     int
	committedPrefixLen map[int]int
	n                  int
	f                  int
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

func NewCommitAndJumpSailfish(n, f int, database component.Database, thresSign *thressign.ThresSignContext, certStore *VerifiedCertStore, logger *log.Logger, logLevel int) *CommitAndJumpSailfish {
	if certStore == nil {
		certStore = NewVerifiedCertStore()
	}
	return &CommitAndJumpSailfish{
		Graph:              NewGraphSailfish(n, logLevel, logger),
		TCs:                make(map[int]*QCBase),
		NVCs:               make(map[int]map[int]*QCBase),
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
		n:                  n,
		f:                  f,
		logLevel:           logLevel,
		log:                logger,
	}
}

func (c *CommitAndJumpSailfish) SetLeaderSelectionMode(mode string) {
	c.Lock.Lock()
	defer c.Lock.Unlock()
	c.leaderSelection = component.NormalizeLeaderSelectionMode(mode)
}

func (c *CommitAndJumpSailfish) SetMultiLeaderCount(count int) {
	c.Lock.Lock()
	defer c.Lock.Unlock()
	c.multiLeaderCount = count
}

func (c *CommitAndJumpSailfish) GetLeaders(view int) []int {
	c.Lock.RLock()
	defer c.Lock.RUnlock()
	return orderedLeadersForView(view, c.n, c.multiLeaderCount, c.leaderSelection)
}

func (c *CommitAndJumpSailfish) getLeadersLocked(view int) []int {
	return orderedLeadersForView(view, c.n, c.multiLeaderCount, c.leaderSelection)
}

func (c *CommitAndJumpSailfish) GetMainLeader(view int) int {
	return c.GetAnchor(view)
}

func (c *CommitAndJumpSailfish) IsLeader(view int, proposer int) bool {
	c.Lock.RLock()
	defer c.Lock.RUnlock()
	return c.isLeaderLocked(view, proposer)
}

func (c *CommitAndJumpSailfish) isLeaderLocked(view int, proposer int) bool {
	for _, leader := range c.getLeadersLocked(view) {
		if leader == proposer {
			return true
		}
	}
	return false
}

func (c *CommitAndJumpSailfish) LeaderIndex(view int, proposer int) int {
	c.Lock.RLock()
	defer c.Lock.RUnlock()
	for idx, leader := range c.getLeadersLocked(view) {
		if leader == proposer {
			return idx
		}
	}
	return -1
}

func (c *CommitAndJumpSailfish) AddNode(name string, nodeHash hashTools.Hash, node *NodeSailfish, qc *QC) ([]string, error) {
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
	var err error
	nodeHash, err = validateNodeSailfishHash(nodeHash, node)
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
		if err := ValidateNodeSailfishRefs(node, c.thresSign, c.certStore); err != nil {
			return nil, err
		}
		c.validatedRefNode[key] = struct{}{}
	}
	if !c.Graph.voteIndexed[name] {
		c.Graph.recordVoteTargets(name, node.StrongEdge)
	}
	return c.Graph.AddNodeAndItsEdge(node, nodeHash, name, qc), nil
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
			c.log.Println("[INFO] AddFirstMsgVote", name, len(node.StrongEdge), c.Graph.FirstMsgVote[name])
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
	c.Graph.AddFirstMsgVote(node, name)
	return nil
}

func (c *CommitAndJumpSailfish) AddTC(view int, tc *QCBase) {
	c.Lock.Lock()
	defer c.Lock.Unlock()
	c.TCs[view] = tc
}

func (c *CommitAndJumpSailfish) AddNVC(view int, leader int, nvc *QCBase) {
	c.Lock.Lock()
	defer c.Lock.Unlock()
	if _, ok := c.NVCs[view]; !ok {
		c.NVCs[view] = make(map[int]*QCBase)
	}
	c.NVCs[view][leader] = nvc
}

func (c *CommitAndJumpSailfish) CanJump(view int, curState *SailfishState) (bool, *SailfishState) {
	c.Lock.RLock()
	defer c.Lock.RUnlock()
	if view < curState.view {
		return false, nil
	}
	flag1 := c.Graph.HasEnoughNodes(view, c.n, c.n-c.f)
	flag2 := c.hasAllLeadersLocked(view)
	_, flag3 := c.TCs[view]
	switch curState.sf_state {
	case SF_PROPOSE, SF_PROPOSESENT, SF_TIMEOUT, SF_TIMEOUTSENT:
		if flag1 {
			if flag2 {
				c.JumpCase[view+1] = 1
				return true, NewSailfishState(view+1, SF_PROPOSE)
			} else if flag3 {
				c.JumpCase[view+1] = 2
				return true, NewSailfishState(view, SF_NOVOTE)
			}
		}
	case SF_NOVOTE, SF_NOVOTESENT:
		flag4 := c.hasNVCForFirstMissingLeaderLocked(view)
		if flag4 {
			return true, NewSailfishState(view+1, SF_PROPOSE)
		}
	}
	return false, nil
}

func (c *CommitAndJumpSailfish) hasAllLeadersLocked(view int) bool {
	for _, leader := range c.getLeadersLocked(view) {
		if !c.Graph.SeeHistory[GetCBCName(view, leader)] {
			return false
		}
	}
	return true
}

func (c *CommitAndJumpSailfish) hasMainLeaderLocked(view int) bool {
	mainLeader := LeaderForView(view, c.n, c.leaderSelection)
	return c.Graph.SeeHistory[GetCBCName(view, mainLeader)]
}

func (c *CommitAndJumpSailfish) HasMainLeader(view int) bool {
	c.Lock.RLock()
	defer c.Lock.RUnlock()
	return c.hasMainLeaderLocked(view)
}

func (c *CommitAndJumpSailfish) MissingLeaders(view int) []int {
	c.Lock.RLock()
	defer c.Lock.RUnlock()
	return c.missingLeadersLocked(view)
}

func (c *CommitAndJumpSailfish) missingLeadersLocked(view int) []int {
	missing := make([]int, 0)
	for _, leader := range c.getLeadersLocked(view) {
		if !c.Graph.SeeHistory[GetCBCName(view, leader)] {
			missing = append(missing, leader)
		}
	}
	return missing
}

func (c *CommitAndJumpSailfish) hasNVCForFirstMissingLeaderLocked(view int) bool {
	missing := c.missingLeadersLocked(view)
	if len(missing) == 0 {
		return true
	}
	leaderNVCs := c.NVCs[view]
	if leaderNVCs == nil {
		return false
	}
	return leaderNVCs[missing[0]] != nil
}

func (c *CommitAndJumpSailfish) firstNVCForMissingLeaderLocked(view int) *QCBase {
	for _, leader := range c.getLeadersLocked(view) {
		if c.Graph.SeeHistory[GetCBCName(view, leader)] {
			continue
		}
		if c.NVCs[view] != nil && c.NVCs[view][leader] != nil {
			return c.NVCs[view][leader]
		}
	}
	return nil
}

func (c *CommitAndJumpSailfish) CanCommitLeaders(view int) []string {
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
		if !c.Graph.HasEnoughVoteTo(leaderName, view+1, c.n, c.n-c.f) {
			break
		}
		prefix = append(prefix, leaderName)
	}
	if len(prefix) <= committedLen {
		return nil
	}
	if c.logLevel > 4 {
		c.log.Println("[DEBUG] CanCommitLeaders", prefix, c.Graph.GetFMVPerView(view+1, c.n))
	}
	return prefix
}

func (c *CommitAndJumpSailfish) CanCommit(view int) (bool, string) {
	prefix := c.CanCommitLeaders(view)
	if len(prefix) == 0 {
		anchorName := GetCBCName(view, c.GetAnchor(view))
		return false, anchorName
	}
	return true, prefix[0]
}

func (c *CommitAndJumpSailfish) GetAnchor(view int) int {
	a := LeaderForView(view, c.n, c.leaderSelection)
	return a
}

func (c *CommitAndJumpSailfish) GetNodeHead(view int) ([]*NodeRef, []*NodeRef, *QCBase, *QCBase) {
	c.Lock.RLock()
	defer c.Lock.RUnlock()
	if view > 1 {
		if c.JumpCase[view] == 1 {
			strongEdge := c.Graph.GetNodeRefPerView(view-1, c.n)
			weakEdge := c.Graph.SelectWeakEdges(strongEdge, view, c.f)
			return strongEdge, weakEdge, nil, nil
		}
		if c.JumpCase[view] == 2 {
			strongEdge := c.Graph.GetNodeRefPerView(view-1, c.n)
			weakEdge := c.Graph.SelectWeakEdges(strongEdge, view, c.f)
			tc, _ := c.TCs[view-1]
			nvc := c.firstNVCForMissingLeaderLocked(view - 1)
			return strongEdge, weakEdge, tc, nvc
		}
	}
	return nil, nil, nil, nil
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

func (c *CommitAndJumpSailfish) strongPathLocked(from string, to string) bool {
	if from == to {
		return true
	}
	visited := make(map[string]bool)
	stack := []string{from}
	for len(stack) > 0 {
		name := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if visited[name] {
			continue
		}
		visited[name] = true
		node := c.Graph.Node[name]
		if node == nil {
			continue
		}
		for _, edge := range node.StrongEdge {
			if edge == nil {
				continue
			}
			if edge.NodeId == to {
				return true
			}
			stack = append(stack, edge.NodeId)
		}
	}
	return false
}

func (c *CommitAndJumpSailfish) strongPathLeaderPrefixLocked(from string, view int) []string {
	prefix := make([]string, 0)
	for _, leader := range c.getLeadersLocked(view) {
		leaderName := GetCBCName(view, leader)
		if !c.Graph.SeeHistory[leaderName] {
			break
		}
		if !c.strongPathLocked(from, leaderName) {
			break
		}
		prefix = append(prefix, leaderName)
	}
	return prefix
}

func (c *CommitAndJumpSailfish) deliverLeaderGroupsLocked(groups [][]string, proposal component.Proposal) {
	for i := len(groups) - 1; i >= 0; i-- {
		for _, name := range groups[i] {
			toCommit := c.AddAndGetToCommit(name, &c.Graph.GraphBase)
			for _, name := range toCommit {
				node, ok := c.Graph.Node[name]
				if !ok {
					log.Println("node not found in graph", name)
					nodeHash := c.Graph.NodeDigests[name].NodeHash
					var err error
					node, err = LoadNodeSailfishFromDatabase(c.database, nodeHash)
					if err != nil {
						log.Println("database err", err)
					}
				}
				c.log.Println("[INFO] commit", name)
				_, view, _, _ := ExtractName(name)
				go component.CommitProposalWithInfo(proposal, node.Proposal, view)
			}
		}
	}
}

func (c *CommitAndJumpSailfish) CommitLeaderPrefix(cls []string, proposal component.Proposal) {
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
		cmv := c.strongPathLeaderPrefixLocked(vPrime, r)
		if len(cmv) == 0 {
			break
		}
		if len(cmv) > c.committedPrefixLen[r] {
			c.committedPrefixLen[r] = len(cmv)
			leaderStack = append(leaderStack, cmv)
		}
		vPrime = cmv[0]
	}
	if view > c.committedRound {
		c.committedRound = view
	}
	c.deliverLeaderGroupsLocked(leaderStack, proposal)
}

func (c *CommitAndJumpSailfish) CommitAnchor(name string, proposal component.Proposal) {
	c.CommitLeaderPrefix([]string{name}, proposal)
}
