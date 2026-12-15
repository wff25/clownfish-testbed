package dag

import (
	"bytes"
	"container/heap"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"sort"
	"sync"

	"clownfish/src/consensus/component"
	"clownfish/src/utils/hashTools"
	"clownfish/src/utils/serialize"
	thressign "clownfish/src/utils/thresSign"
)

type NodeBullsharkHead struct {
	StrongEdge []*NodeRef
	WeakEdge   []*NodeRef
}

func (n *NodeBullsharkHead) GetEdge() []*NodeRef {
	edges := make([]*NodeRef, 0, len(n.StrongEdge)+len(n.WeakEdge))
	edges = append(edges, n.StrongEdge...)
	edges = append(edges, n.WeakEdge...)
	return edges
}

func (n *NodeBullsharkHead) GetEdgeName() []string {
	edges := n.GetEdge()
	edgeNames := make([]string, 0)
	for _, nr := range edges {
		edgeNames = append(edgeNames, nr.NodeId)
	}
	return edgeNames
}

type NodeBullshark struct {
	DefaultNode
	NodeBullsharkHead
	Proposal     []byte
	ProposalHash hashTools.Hash
	ProposalSize int
}

func newNodeBullshark(strongEdge []*NodeRef, weakEdge []*NodeRef, proposal []byte) *NodeBullshark {
	proposalHash := hashTools.Hash(nil)
	if len(proposal) > 0 {
		proposalHash = hashTools.Sha256(proposal)
	}
	return &NodeBullshark{
		NodeBullsharkHead: NodeBullsharkHead{
			StrongEdge: strongEdge,
			WeakEdge:   weakEdge,
		},
		Proposal:     proposal,
		ProposalHash: proposalHash,
		ProposalSize: len(proposal),
	}
}

type nodeBullsharkHashView struct {
	NodeBullsharkHead
	ProposalHash hashTools.Hash
	ProposalSize int
}

func canonicalNodeRefsForHash(refs []*NodeRef) []*NodeRef {
	if len(refs) == 0 {
		return nil
	}
	return refs
}

func canonicalNodeBullsharkHeadForHash(head NodeBullsharkHead) NodeBullsharkHead {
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

func encodeNodeBullsharkHashView(n *NodeBullshark) []byte {
	head := canonicalNodeBullsharkHeadForHash(n.NodeBullsharkHead)
	buf := bytes.NewBuffer(make([]byte, 0, 256))
	writeNodeRefListCanonical(buf, head.StrongEdge)
	writeNodeRefListCanonical(buf, head.WeakEdge)
	writeBytesWithLen(buf, n.ProposalHash)
	var sizeBuf [8]byte
	binary.BigEndian.PutUint64(sizeBuf[:], uint64(n.ProposalSize))
	buf.Write(sizeBuf[:])
	return buf.Bytes()
}

func (n *NodeBullshark) Clone() *NodeBullshark {
	if n == nil {
		return nil
	}
	return &NodeBullshark{
		NodeBullsharkHead: NodeBullsharkHead{
			StrongEdge: cloneNodeRefs(n.StrongEdge),
			WeakEdge:   cloneNodeRefs(n.WeakEdge),
		},
		Proposal:     append([]byte(nil), n.Proposal...),
		ProposalHash: cloneHash(n.ProposalHash),
		ProposalSize: n.ProposalSize,
	}
}

func LoadNodeBullsharkFromDatabase(database component.Database, nodeHash hashTools.Hash) (*NodeBullshark, error) {
	var node NodeBullshark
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

func (n *NodeBullshark) Hash() hashTools.Hash {
	if len(n.ProposalHash) == 0 && len(n.Proposal) > 0 {
		n.ProposalHash = hashTools.Sha256(n.Proposal)
	}
	if n.ProposalSize == 0 && len(n.Proposal) > 0 {
		n.ProposalSize = len(n.Proposal)
	}
	return hashTools.Sha256(encodeNodeBullsharkHashView(n))
}

func (n *NodeBullshark) HeaderOnly() *NodeBullshark {
	if len(n.ProposalHash) == 0 && len(n.Proposal) > 0 {
		n.ProposalHash = hashTools.Sha256(n.Proposal)
	}
	if n.ProposalSize == 0 && len(n.Proposal) > 0 {
		n.ProposalSize = len(n.Proposal)
	}
	return &NodeBullshark{
		NodeBullsharkHead: NodeBullsharkHead{
			StrongEdge: cloneNodeRefs(n.StrongEdge),
			WeakEdge:   cloneNodeRefs(n.WeakEdge),
		},
		Proposal:     nil,
		ProposalHash: cloneHash(n.ProposalHash),
		ProposalSize: n.ProposalSize,
	}
}

func (n *NodeBullshark) HasInlineProposal() bool {
	return len(n.Proposal) > 0
}

func (n *NodeBullshark) GetNodeRef(nodeId string, cert *QC) *NodeRef {
	return &NodeRef{
		NodeId:   nodeId,
		NodeHash: n.Hash(),
		Cert:     cloneQC(cert),
	}
}

func (n *NodeBullshark) GetNodeDigest(nodeId string, cert *QC) *NodeBullsharkDigest {
	return &NodeBullsharkDigest{
		NodeBullsharkHead: NodeBullsharkHead{
			StrongEdge: cloneNodeRefs(n.StrongEdge),
			WeakEdge:   cloneNodeRefs(n.WeakEdge),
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

func ValidateNodeBullsharkRefs(node *NodeBullshark, thresSign *thressign.ThresSignContext, certStore *VerifiedCertStore) error {
	if node == nil {
		return nil
	}
	if err := ValidateNodeRefs(node.StrongEdge, thresSign, certStore); err != nil {
		return err
	}
	return ValidateNodeRefs(node.WeakEdge, thresSign, certStore)
}

func validateNodeBullsharkHash(nodeHash hashTools.Hash, node *NodeBullshark) (hashTools.Hash, error) {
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

type NodeBullsharkDigest struct {
	NodeBullsharkHead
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

type GraphBullshark struct {
	N int //num of node per view
	GraphBase
	NodeDigests           map[string]*NodeBullsharkDigest
	Node                  map[string]*NodeBullshark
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

func NewGraphBullshark(n int, logLevel int, logger *log.Logger) *GraphBullshark {
	h := &MinHeap{}
	heap.Init(h)
	return &GraphBullshark{
		N:           n,
		GraphBase:   *NewGraphBase(n, logLevel, logger),
		NodeDigests: make(map[string]*NodeBullsharkDigest),
		Node:        make(map[string]*NodeBullshark),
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

func (g *GraphBullshark) indexSeenNode(name string) {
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

func (g *GraphBullshark) indexVotes(name string) {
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

func (g *GraphBullshark) recordVoteTargets(name string, targets []*NodeRef) {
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

func (g *GraphBullshark) indexFirstMessage(name string) {
	if g.FirstMsgSeen[name] {
		return
	}
	_, view, _, _ := ExtractName(name)
	g.FirstMsgSeen[name] = true
	g.FirstMsgCountByView[view]++
}

func (g *GraphBullshark) HasEnoughNodes(view int, n int, threshold int) bool {
	return g.SeenCountByView[view] >= threshold
}

func (g *GraphBullshark) HasEnoughFirstMessages(view int, threshold int) bool {
	return g.FirstMsgCountByView[view] >= threshold
}

func (g *GraphBullshark) HasEnoughVoteTo(name string, view int, n int, threshold int) bool {
	return g.VoteCountByViewTarget[view][name] >= threshold
}

func (g *GraphBullshark) CountDeliveredStrongVotes(view int, target string) int {
	return g.VoteCountByViewTarget[view][target]
}

func (g *GraphBullshark) GetFMVPerView(view int, n int) map[string]map[string]bool {
	result := make(map[string]map[string]bool)
	for _, name := range g.SeenNodeNamesByView[view] {
		if fmv, ok := g.FirstMsgVote[name]; ok {
			result[name] = fmv
		}
	}
	return result
}

func (g *GraphBullshark) GetNodeRefPerView(view int, n int) []*NodeRef {
	result := make([]*NodeRef, 0, len(g.SeenNodeRefsByView[view]))
	for _, ref := range g.SeenNodeRefsByView[view] {
		result = append(result, cloneNodeRef(ref))
	}
	return result
}

func (g *GraphBullshark) GetNonAnchorNodeRefPerView(view int, n int, anchor int) []*NodeRef {
	result := make([]*NodeRef, 0)
	for _, nodeRef := range g.SeenNodeRefsByView[view] {
		_, _, proposer, _ := ExtractName(nodeRef.NodeId)
		if proposer != anchor {
			result = append(result, cloneNodeRef(nodeRef))
		}
	}
	return result
}

func (g *GraphBullshark) Path(from string, to string) bool {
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
			if e != nil {
				stack = append(stack, e.NodeId)
			}
		}
	}
	return false
}

func sortNodeNames(names []string) {
	sort.Slice(names, func(i, j int) bool {
		_, vi, pi, _ := ExtractName(names[i])
		_, vj, pj, _ := ExtractName(names[j])
		if vi != vj {
			return vi < vj
		}
		if pi != pj {
			return pi < pj
		}
		return names[i] < names[j]
	})
}

func (g *GraphBullshark) CausalHistory(start string, committed map[string]bool) []string {
	visited := make(map[string]bool)
	result := make([]string, 0)
	stack := []string{start}
	for len(stack) > 0 {
		v := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if visited[v] || committed[v] {
			continue
		}
		visited[v] = true
		if _, ok := g.NodeDigests[v]; !ok {
			continue
		}
		result = append(result, v)
		node := g.Node[v]
		if node == nil {
			continue
		}
		for _, e := range node.GetEdge() {
			if e != nil {
				stack = append(stack, e.NodeId)
			}
		}
	}
	sortNodeNames(result)
	return result
}

func (g *GraphBullshark) reachableFromEdges(starts []*NodeRef) map[string]bool {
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

func (g *GraphBullshark) markReachableFrom(start *NodeRef, reachable map[string]bool) {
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

func (g *GraphBullshark) SelectWeakEdges(strongEdges []*NodeRef, round int, limit int) []*NodeRef {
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

func (g *GraphBullshark) StoreNodeDigest(node *NodeBullshark, nodeHash hashTools.Hash, name string, qc *QC) {
	if _, exists := g.NodeDigests[name]; !exists {
		g.NodeQCs[name] = cloneQC(qc)
		g.NodeDigests[name] = node.GetNodeDigest(name, qc)
		g.NodeDigests[name].NodeHash = nodeHash
		g.Node[name] = node
	}
}

func (g *GraphBullshark) AddNodeAndItsEdge(node *NodeBullshark, nodeHash hashTools.Hash, name string, qc *QC) []string {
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

func (g *GraphBullshark) AddFirstMsgVote(fmv *NodeBullshark, name string) {
	g.indexFirstMessage(name)
}

type CommitAndJumpBullshark struct {
	Lock  sync.RWMutex
	Graph *GraphBullshark
	CommitAnchorBase
	database         component.Database
	thresSign        *thressign.ThresSignContext
	certStore        *VerifiedCertStore
	validatedRefNode map[validationKey]struct{}
	validatedNodeQC  map[validationKey]struct{}
	leaderSelection  string
	n                int
	f                int
	logLevel         int
	log              *log.Logger
}

type validationKey struct {
	nodeID   string
	nodeHash string
}

func newValidationKey(nodeID string, nodeHash hashTools.Hash) validationKey {
	return validationKey{nodeID: nodeID, nodeHash: string(nodeHash)}
}

func NewCommitAndJumpBullshark(n, f int, database component.Database, thresSign *thressign.ThresSignContext, certStore *VerifiedCertStore, logger *log.Logger, logLevel int) *CommitAndJumpBullshark {
	if certStore == nil {
		certStore = NewVerifiedCertStore()
	}
	return &CommitAndJumpBullshark{
		Graph:            NewGraphBullshark(n, logLevel, logger),
		CommitAnchorBase: *NewCommitAnchorBase(logLevel, logger),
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

func (c *CommitAndJumpBullshark) validateBullsharkNodeShape(name string, node *NodeBullshark) error {
	if node == nil {
		return errors.New("node: missing node")
	}
	metaName, view, _, _ := ExtractName(name)
	if metaName != "cbc" || view <= 1 {
		return nil
	}
	if len(node.StrongEdge) < c.n-c.f {
		return fmt.Errorf("bullshark node: strong edge count %d below quorum %d", len(node.StrongEdge), c.n-c.f)
	}
	for _, ref := range node.StrongEdge {
		if ref == nil {
			return errors.New("bullshark node: nil strong edge")
		}
		_, edgeView, _, _ := ExtractName(ref.NodeId)
		if edgeView != view-1 {
			return fmt.Errorf("bullshark node: strong edge %s not from previous round %d", ref.NodeId, view-1)
		}
	}
	return nil
}

func (c *CommitAndJumpBullshark) SetLeaderSelectionMode(mode string) {
	c.Lock.Lock()
	defer c.Lock.Unlock()
	c.leaderSelection = component.NormalizeLeaderSelectionMode(mode)
}

func (c *CommitAndJumpBullshark) AddNode(name string, nodeHash hashTools.Hash, node *NodeBullshark, qc *QC) ([]string, error) {
	c.Lock.Lock()
	defer c.Lock.Unlock()
	if node == nil {
		var err error
		node, err = LoadNodeBullsharkFromDatabase(c.database, nodeHash)
		if err != nil {
			log.Println(err)
			return nil, err
		}
	}
	var err error
	nodeHash, err = validateNodeBullsharkHash(nodeHash, node)
	if err != nil {
		return nil, err
	}
	if err := c.validateBullsharkNodeShape(name, node); err != nil {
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
		if err := ValidateNodeBullsharkRefs(node, c.thresSign, c.certStore); err != nil {
			return nil, err
		}
		c.validatedRefNode[key] = struct{}{}
	}
	if !c.Graph.voteIndexed[name] {
		c.Graph.recordVoteTargets(name, node.StrongEdge)
	}
	updated := c.Graph.AddNodeAndItsEdge(node, nodeHash, name, qc)
	return updated, nil
}

func (c *CommitAndJumpBullshark) AddFirstMsgVote(name string, nodeHash hashTools.Hash, node *NodeBullshark) error {
	c.Lock.Lock()
	defer c.Lock.Unlock()
	if node == nil {
		var err error
		node, err = LoadNodeBullsharkFromDatabase(c.database, nodeHash)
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
	nodeHash, err = validateNodeBullsharkHash(nodeHash, node)
	if err != nil {
		return err
	}
	key := newValidationKey(name, nodeHash)
	if _, ok := c.validatedRefNode[key]; !ok {
		if err := ValidateNodeBullsharkRefs(node, c.thresSign, c.certStore); err != nil {
			return err
		}
		c.validatedRefNode[key] = struct{}{}
	}
	c.Graph.AddFirstMsgVote(node, name)
	return nil
}

func (c *CommitAndJumpBullshark) CanAdvance(curState *BullsharkState) (bool, *BullsharkState) {
	c.Lock.RLock()
	defer c.Lock.RUnlock()
	view := curState.view
	if !c.Graph.HasEnoughNodes(view, c.n, c.n-c.f) {
		return false, nil
	}
	if curState.bs_state == BS_TIMEOUT_EXPIRED {
		return true, NewBullsharkState(view+1, BS_PROPOSE)
	}
	if c.IsAnchorRound(view) {
		anchorName := GetCBCName(view, c.GetAnchor(view))
		if c.Graph.SeeHistory[anchorName] {
			return true, NewBullsharkState(view+1, BS_PROPOSE)
		}
		return false, nil
	}
	prevAnchorView := view - 1
	if !c.IsAnchorRound(prevAnchorView) {
		return false, nil
	}
	prevAnchorName := GetCBCName(prevAnchorView, c.GetAnchor(prevAnchorView))
	votes := c.Graph.CountDeliveredStrongVotes(view, prevAnchorName)
	nonVotes := c.Graph.SeenCountByView[view] - votes
	if votes >= c.f+1 || nonVotes >= c.n-c.f {
		return true, NewBullsharkState(view+1, BS_PROPOSE)
	}
	return false, nil
}

func (c *CommitAndJumpBullshark) CanCommit(view int) (bool, string) {
	if !c.IsAnchorRound(view) {
		return false, ""
	}
	anchor := c.GetAnchor(view)
	c.Lock.RLock()
	defer c.Lock.RUnlock()
	anchorName := GetCBCName(view, anchor)
	if _, ok := c.Graph.SeeHistory[anchorName]; !ok {
		return false, anchorName
	}
	result := c.Graph.CountDeliveredStrongVotes(view+1, anchorName) >= c.f+1
	if c.logLevel > 4 {
		c.log.Println("[DEBUG] CanCommit", result, anchorName, c.Graph.GetFMVPerView(view+1, c.n))
	}
	return result, anchorName
}

func (c *CommitAndJumpBullshark) IsAnchorRound(view int) bool {
	return IsBullsharkAnchorRound(view)
}

func (c *CommitAndJumpBullshark) GetAnchor(view int) int {
	a := LeaderForView(view, c.n, c.leaderSelection)
	return a
}

func (c *CommitAndJumpBullshark) IsLeaderVertex(view int, proposer int) bool {
	return IsBullsharkLeaderVertexWithMode(view, proposer, c.n, c.leaderSelection)
}

func (c *CommitAndJumpBullshark) GetNodeHead(view int) ([]*NodeRef, []*NodeRef) {
	c.Lock.RLock()
	defer c.Lock.RUnlock()
	if view > 1 {
		strongEdge := c.Graph.GetNodeRefPerView(view-1, c.n)
		weakEdge := c.Graph.SelectWeakEdges(strongEdge, view, c.f)
		return strongEdge, weakEdge
	}
	return nil, nil
}

func (c *CommitAndJumpBullshark) PrintGraph() map[string]map[string]bool {
	c.Lock.RLock()
	defer c.Lock.RUnlock()
	return c.Graph.AdjList
}

func (c *CommitAndJumpBullshark) anchorsToOrderLocked(anchorName string) []string {
	if c.CommittedAnchor[anchorName] {
		return nil
	}
	_, anchorView, _, _ := ExtractName(anchorName)
	anchors := make([]string, 0)
	currentAnchor := anchorName
	for view := anchorView - 2; view >= 1; view -= 2 {
		prevAnchor := GetCBCName(view, c.GetAnchor(view))
		if c.CommittedAnchor[prevAnchor] {
			continue
		}
		if c.Graph.Path(currentAnchor, prevAnchor) {
			anchors = append(anchors, prevAnchor)
			currentAnchor = prevAnchor
		}
	}
	for i, j := 0, len(anchors)-1; i < j; i, j = i+1, j-1 {
		anchors[i], anchors[j] = anchors[j], anchors[i]
	}
	anchors = append(anchors, anchorName)
	return anchors
}

func (c *CommitAndJumpBullshark) CommitAnchor(name string, proposal component.Proposal) {
	c.Lock.Lock()
	anchors := c.anchorsToOrderLocked(name)
	for _, anchorName := range anchors {
		if c.CommittedAnchor[anchorName] {
			continue
		}
		if c.logLevel > 2 {
			c.log.Println("[INFO] commitAnchor", anchorName)
		}
		c.CommittedAnchor[anchorName] = true
		toCommit := c.Graph.CausalHistory(anchorName, c.CommittedNode)
		for _, nodeName := range toCommit {
			if c.CommittedNode[nodeName] {
				continue
			}
			node, ok := c.Graph.Node[nodeName]
			if !ok {
				digest, digestOK := c.Graph.NodeDigests[nodeName]
				if !digestOK {
					continue
				}
				var err error
				node, err = LoadNodeBullsharkFromDatabase(c.database, digest.NodeHash)
				if err != nil {
					log.Println("database err", err)
					continue
				}
			}
			c.CommittedNode[nodeName] = true
			if c.logLevel > 2 {
				c.log.Println("[INFO] commit", nodeName)
			}
			_, view, _, _ := ExtractName(nodeName)
			go func(data []byte, view int, vertex string) {
				if observer, ok := proposal.(interface {
					CommitVertexWithInfo([]byte, int, string, string)
				}); ok {
					observer.CommitVertexWithInfo(data, view, "Bullshark", vertex)
				} else {
					component.CommitProposalWithInfo(proposal, data, view)
				}
			}(node.Proposal, view, nodeName)
		}
	}
	c.Lock.Unlock()
}
