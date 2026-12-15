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

type NodeAngelfishHead struct {
	StrongEdge       []*NodeRef
	WeakEdge         []*NodeRef
	TC               *QCBase
	NVC              *QCBase
	ProposeNextRound bool
}

func (n *NodeAngelfishHead) GetEdge() []*NodeRef {
	edges := make([]*NodeRef, 0, len(n.StrongEdge)+len(n.WeakEdge))
	edges = append(edges, n.StrongEdge...)
	edges = append(edges, n.WeakEdge...)
	return edges
}

func (n *NodeAngelfishHead) GetEdgeName() []string {
	edges := n.GetEdge()
	edgeNames := make([]string, 0)
	for _, nr := range edges {
		edgeNames = append(edgeNames, nr.NodeId)
	}
	return edgeNames
}

type NodeAngelfish struct {
	DefaultNode
	NodeAngelfishHead
	Proposal     []byte
	ProposalHash hashTools.Hash
	ProposalSize int
}

func newNodeAngelfish(strongEdge []*NodeRef, weakEdge []*NodeRef, tc *QCBase, nvc *QCBase, proposeNextRound bool, proposal []byte) *NodeAngelfish {
	proposalHash := hashTools.Hash(nil)
	if len(proposal) > 0 {
		proposalHash = hashTools.Sha256(proposal)
	}
	return &NodeAngelfish{
		NodeAngelfishHead: NodeAngelfishHead{
			StrongEdge:       strongEdge,
			WeakEdge:         weakEdge,
			TC:               tc,
			NVC:              nvc,
			ProposeNextRound: proposeNextRound,
		},
		Proposal:     proposal,
		ProposalHash: proposalHash,
		ProposalSize: len(proposal),
	}
}

type nodeAngelfishHashView struct {
	NodeAngelfishHead
	ProposalHash hashTools.Hash
	ProposalSize int
}

func canonicalNodeRefsForHash(refs []*NodeRef) []*NodeRef {
	if len(refs) == 0 {
		return nil
	}
	return refs
}

func canonicalNodeAngelfishHeadForHash(head NodeAngelfishHead) NodeAngelfishHead {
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

func encodeNodeAngelfishHashView(n *NodeAngelfish) []byte {
	head := canonicalNodeAngelfishHeadForHash(n.NodeAngelfishHead)
	buf := bytes.NewBuffer(make([]byte, 0, 256))
	writeNodeRefListCanonical(buf, head.StrongEdge)
	writeNodeRefListCanonical(buf, head.WeakEdge)
	writeQCBaseCanonical(buf, head.TC)
	writeQCBaseCanonical(buf, head.NVC)
	if head.ProposeNextRound {
		buf.WriteByte(1)
	} else {
		buf.WriteByte(0)
	}
	writeBytesWithLen(buf, n.ProposalHash)
	var sizeBuf [8]byte
	binary.BigEndian.PutUint64(sizeBuf[:], uint64(n.ProposalSize))
	buf.Write(sizeBuf[:])
	return buf.Bytes()
}

func (n *NodeAngelfish) Clone() *NodeAngelfish {
	if n == nil {
		return nil
	}
	return &NodeAngelfish{
		NodeAngelfishHead: NodeAngelfishHead{
			StrongEdge:       cloneNodeRefs(n.StrongEdge),
			WeakEdge:         cloneNodeRefs(n.WeakEdge),
			TC:               cloneQCBase(n.TC),
			NVC:              cloneQCBase(n.NVC),
			ProposeNextRound: n.ProposeNextRound,
		},
		Proposal:     append([]byte(nil), n.Proposal...),
		ProposalHash: cloneHash(n.ProposalHash),
		ProposalSize: n.ProposalSize,
	}
}

func LoadNodeAngelfishFromDatabase(database component.Database, nodeHash hashTools.Hash) (*NodeAngelfish, error) {
	var node NodeAngelfish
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

func (n *NodeAngelfish) Hash() hashTools.Hash {
	if len(n.ProposalHash) == 0 && len(n.Proposal) > 0 {
		n.ProposalHash = hashTools.Sha256(n.Proposal)
	}
	if n.ProposalSize == 0 && len(n.Proposal) > 0 {
		n.ProposalSize = len(n.Proposal)
	}
	return hashTools.Sha256(encodeNodeAngelfishHashView(n))
}

func (n *NodeAngelfish) HeaderOnly() *NodeAngelfish {
	if len(n.ProposalHash) == 0 && len(n.Proposal) > 0 {
		n.ProposalHash = hashTools.Sha256(n.Proposal)
	}
	if n.ProposalSize == 0 && len(n.Proposal) > 0 {
		n.ProposalSize = len(n.Proposal)
	}
	return &NodeAngelfish{
		NodeAngelfishHead: NodeAngelfishHead{
			StrongEdge:       cloneNodeRefs(n.StrongEdge),
			WeakEdge:         cloneNodeRefs(n.WeakEdge),
			TC:               cloneQCBase(n.TC),
			NVC:              cloneQCBase(n.NVC),
			ProposeNextRound: n.ProposeNextRound,
		},
		Proposal:     nil,
		ProposalHash: cloneHash(n.ProposalHash),
		ProposalSize: n.ProposalSize,
	}
}

func (n *NodeAngelfish) HasInlineProposal() bool {
	return len(n.Proposal) > 0
}

func (n *NodeAngelfish) GetNodeRef(nodeId string, cert *QC) *NodeRef {
	return &NodeRef{
		NodeId:   nodeId,
		NodeHash: n.Hash(),
		Cert:     cloneQC(cert),
	}
}

func (n *NodeAngelfish) GetNodeDigest(nodeId string, cert *QC) *NodeAngelfishDigest {
	return &NodeAngelfishDigest{
		NodeAngelfishHead: NodeAngelfishHead{
			StrongEdge:       cloneNodeRefs(n.StrongEdge),
			WeakEdge:         cloneNodeRefs(n.WeakEdge),
			TC:               cloneQCBase(n.TC),
			NVC:              cloneQCBase(n.NVC),
			ProposeNextRound: n.ProposeNextRound,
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

func ValidateNodeAngelfishRefs(node *NodeAngelfish, thresSign *thressign.ThresSignContext, certStore *VerifiedCertStore) error {
	if node == nil {
		return nil
	}
	if err := ValidateNodeRefs(node.StrongEdge, thresSign, certStore); err != nil {
		return err
	}
	return ValidateNodeRefs(node.WeakEdge, thresSign, certStore)
}

func validateNodeAngelfishHash(nodeHash hashTools.Hash, node *NodeAngelfish) (hashTools.Hash, error) {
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

type NodeAngelfishDigest struct {
	NodeAngelfishHead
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

type GraphAngelfish struct {
	N int //num of node per view
	GraphBase
	NodeDigests             map[string]*NodeAngelfishDigest
	Node                    map[string]*NodeAngelfish
	NodeQCs                 map[string]*QC
	FirstMsgVote            map[string]map[string]bool
	FirstMsgSeen            map[string]bool
	FirstMsgCountByView     map[int]int
	SeenCountByView         map[int]int
	SeenNodeNamesByView     map[int][]string
	SeenNodeRefsByView      map[int][]*NodeRef
	VoteCountByViewTarget   map[int]map[string]int
	VoteAuthorsByViewTarget map[int]map[string]map[int]bool
	RoundEntryAuthors       map[int]map[int]bool
	SupportAuthorsByView    map[int]map[int]bool
	AnnouncedProposers      map[int]map[int]bool
	seenIndexed             map[string]bool
	voteIndexed             map[string]bool
	supportIndexed          map[int]map[int]bool
}

func NewGraphAngelfish(n int, logLevel int, logger *log.Logger) *GraphAngelfish {
	h := &MinHeap{}
	heap.Init(h)
	return &GraphAngelfish{
		N:           n,
		GraphBase:   *NewGraphBase(n, logLevel, logger),
		NodeDigests: make(map[string]*NodeAngelfishDigest),
		Node:        make(map[string]*NodeAngelfish),
		NodeQCs:     make(map[string]*QC),

		FirstMsgVote:            make(map[string]map[string]bool),
		FirstMsgSeen:            make(map[string]bool),
		FirstMsgCountByView:     make(map[int]int),
		SeenCountByView:         make(map[int]int),
		SeenNodeNamesByView:     make(map[int][]string),
		SeenNodeRefsByView:      make(map[int][]*NodeRef),
		VoteCountByViewTarget:   make(map[int]map[string]int),
		VoteAuthorsByViewTarget: make(map[int]map[string]map[int]bool),
		RoundEntryAuthors:       make(map[int]map[int]bool),
		SupportAuthorsByView:    make(map[int]map[int]bool),
		AnnouncedProposers:      make(map[int]map[int]bool),
		seenIndexed:             make(map[string]bool),
		voteIndexed:             make(map[string]bool),
		supportIndexed:          make(map[int]map[int]bool),
	}
}

func (g *GraphAngelfish) indexSeenNode(name string) {
	if g.seenIndexed[name] {
		return
	}
	_, view, proposer, _ := ExtractName(name)
	g.seenIndexed[name] = true
	g.SeenCountByView[view]++
	g.SeenNodeNamesByView[view] = append(g.SeenNodeNamesByView[view], name)
	g.markRoundEntryAuthor(view, proposer)
	if digest, ok := g.NodeDigests[name]; ok {
		g.SeenNodeRefsByView[view] = append(g.SeenNodeRefsByView[view], cloneNodeRef(&digest.NodeRef))
	}
	g.indexVotes(name)
}

func (g *GraphAngelfish) indexVotes(name string) {
	if g.voteIndexed[name] {
		return
	}
	fmv, ok := g.FirstMsgVote[name]
	if !ok {
		return
	}
	_, view, author, _ := ExtractName(name)
	if _, ok := g.VoteCountByViewTarget[view]; !ok {
		g.VoteCountByViewTarget[view] = make(map[string]int)
	}
	for target := range fmv {
		g.addVoteAuthor(view, target, author)
	}
	g.voteIndexed[name] = true
}

func (g *GraphAngelfish) addVoteAuthor(view int, target string, author int) {
	if _, ok := g.VoteAuthorsByViewTarget[view]; !ok {
		g.VoteAuthorsByViewTarget[view] = make(map[string]map[int]bool)
	}
	if _, ok := g.VoteAuthorsByViewTarget[view][target]; !ok {
		g.VoteAuthorsByViewTarget[view][target] = make(map[int]bool)
	}
	if g.VoteAuthorsByViewTarget[view][target][author] {
		return
	}
	g.VoteAuthorsByViewTarget[view][target][author] = true
	if _, ok := g.VoteCountByViewTarget[view]; !ok {
		g.VoteCountByViewTarget[view] = make(map[string]int)
	}
	g.VoteCountByViewTarget[view][target] = len(g.VoteAuthorsByViewTarget[view][target])
}

func (g *GraphAngelfish) markRoundEntryAuthor(view int, author int) {
	if author < 0 {
		return
	}
	if _, ok := g.RoundEntryAuthors[view]; !ok {
		g.RoundEntryAuthors[view] = make(map[int]bool)
	}
	g.RoundEntryAuthors[view][author] = true
}

func (g *GraphAngelfish) addRoundEntryAuthor(view int, author int) bool {
	if author < 0 {
		return false
	}
	if _, ok := g.RoundEntryAuthors[view]; !ok {
		g.RoundEntryAuthors[view] = make(map[int]bool)
	}
	if g.RoundEntryAuthors[view][author] {
		return false
	}
	g.RoundEntryAuthors[view][author] = true
	return true
}

func (g *GraphAngelfish) addSupportAuthor(view int, author int) bool {
	if author < 0 {
		return false
	}
	if _, ok := g.SupportAuthorsByView[view]; !ok {
		g.SupportAuthorsByView[view] = make(map[int]bool)
	}
	if g.SupportAuthorsByView[view][author] {
		return false
	}
	g.SupportAuthorsByView[view][author] = true
	return true
}

func (g *GraphAngelfish) markAnnouncedProposer(view int, author int) {
	if author < 0 {
		return
	}
	if _, ok := g.AnnouncedProposers[view]; !ok {
		g.AnnouncedProposers[view] = make(map[int]bool)
	}
	g.AnnouncedProposers[view][author] = true
}

func (g *GraphAngelfish) recordProposeNext(name string, proposeNextRound bool) {
	if !proposeNextRound {
		return
	}
	_, view, author, _ := ExtractName(name)
	g.markAnnouncedProposer(view+1, author)
}

func (g *GraphAngelfish) recordVoteTargets(name string, targets []*NodeRef) {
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

func (g *GraphAngelfish) indexFirstMessage(name string) {
	if g.FirstMsgSeen[name] {
		return
	}
	_, view, _, _ := ExtractName(name)
	g.FirstMsgSeen[name] = true
	g.FirstMsgCountByView[view]++
}

func (g *GraphAngelfish) HasEnoughNodes(view int, n int, threshold int) bool {
	return g.SeenCountByView[view] >= threshold
}

func (g *GraphAngelfish) RoundEntryCount(view int) int {
	return len(g.RoundEntryAuthors[view])
}

func (g *GraphAngelfish) HasEnoughRoundEntry(view int, threshold int) bool {
	return g.RoundEntryCount(view) >= threshold
}

func (g *GraphAngelfish) HasEnoughCertifiedProposers(view int, threshold int) bool {
	if threshold <= 0 {
		return true
	}
	return g.SeenCountByView[view] >= threshold
}

func (g *GraphAngelfish) HasEnoughFirstMessages(view int, threshold int) bool {
	return g.FirstMsgCountByView[view] >= threshold
}

func (g *GraphAngelfish) HasEnoughVoteTo(name string, view int, n int, threshold int) bool {
	return len(g.VoteAuthorsByViewTarget[view][name]) >= threshold
}

func (g *GraphAngelfish) GetFMVPerView(view int, n int) map[string]map[string]bool {
	result := make(map[string]map[string]bool)
	for _, name := range g.SeenNodeNamesByView[view] {
		if fmv, ok := g.FirstMsgVote[name]; ok {
			result[name] = fmv
		}
	}
	return result
}

func (g *GraphAngelfish) GetNodeRefPerView(view int, n int) []*NodeRef {
	result := make([]*NodeRef, 0, len(g.SeenNodeRefsByView[view]))
	for _, ref := range g.SeenNodeRefsByView[view] {
		result = append(result, cloneNodeRef(ref))
	}
	return result
}

func (g *GraphAngelfish) GetNonAnchorNodeRefPerView(view int, n int, anchor int) []*NodeRef {
	result := make([]*NodeRef, 0)
	for _, nodeRef := range g.SeenNodeRefsByView[view] {
		_, _, proposer, _ := ExtractName(nodeRef.NodeId)
		if proposer != anchor {
			result = append(result, cloneNodeRef(nodeRef))
		}
	}
	return result
}

func (g *GraphAngelfish) reachableFromEdges(starts []*NodeRef) map[string]bool {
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

func (g *GraphAngelfish) markReachableFrom(start *NodeRef, reachable map[string]bool) {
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

func (g *GraphAngelfish) SelectWeakEdges(strongEdges []*NodeRef, round int, limit int) []*NodeRef {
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

func (g *GraphAngelfish) StoreNodeDigest(node *NodeAngelfish, nodeHash hashTools.Hash, name string, qc *QC) {
	if _, exists := g.NodeDigests[name]; !exists {
		g.NodeQCs[name] = cloneQC(qc)
		g.NodeDigests[name] = node.GetNodeDigest(name, qc)
		g.NodeDigests[name].NodeHash = nodeHash
		g.Node[name] = node
		g.recordProposeNext(name, node.ProposeNextRound)
	}
}

func (g *GraphAngelfish) AddNodeAndItsEdge(node *NodeAngelfish, nodeHash hashTools.Hash, name string, qc *QC) []string {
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

func (g *GraphAngelfish) AddFirstMsgVote(fmv *NodeAngelfish, name string) {
	g.indexFirstMessage(name)
	g.recordVoteTargets(name, fmv.StrongEdge)
	g.recordProposeNext(name, fmv.ProposeNextRound)
}

func (g *GraphAngelfish) AddSupport(msg *SupportMessage, target string) bool {
	if msg == nil {
		return false
	}
	updated := false
	switch msg.Type {
	case SUPPORT:
		if _, ok := g.supportIndexed[msg.Round]; !ok {
			g.supportIndexed[msg.Round] = make(map[int]bool)
		}
		if g.supportIndexed[msg.Round][msg.From] {
			return false
		}
		g.supportIndexed[msg.Round][msg.From] = true
		if g.addSupportAuthor(msg.Round, msg.From) {
			updated = true
		}
		if g.addRoundEntryAuthor(msg.Round, msg.From) {
			updated = true
		}
		if msg.ProposeNextRound {
			g.markAnnouncedProposer(msg.Round+1, msg.From)
		}
		if msg.Vote && target != "" {
			before := len(g.VoteAuthorsByViewTarget[msg.Round][target])
			g.addVoteAuthor(msg.Round, target, msg.From)
			if len(g.VoteAuthorsByViewTarget[msg.Round][target]) != before {
				updated = true
			}
		}
	case SUPPORT_VC:
		for _, author := range msg.Signers {
			if g.addSupportAuthor(msg.Round, author) {
				updated = true
			}
			if g.addRoundEntryAuthor(msg.Round, author) {
				updated = true
			}
		}
	case SUPPORT_CVC:
		if target == "" {
			return false
		}
		for _, author := range msg.Signers {
			before := len(g.VoteAuthorsByViewTarget[msg.Round][target])
			g.addVoteAuthor(msg.Round, target, author)
			if len(g.VoteAuthorsByViewTarget[msg.Round][target]) != before {
				updated = true
			}
		}
	}
	return updated
}

func (g *GraphAngelfish) VertexVoteCountTo(name string, view int) int {
	authors := make(map[int]bool)
	for voterName, fmv := range g.FirstMsgVote {
		if !fmv[name] {
			continue
		}
		_, voterView, author, _ := ExtractName(voterName)
		if voterView == view {
			authors[author] = true
		}
	}
	return len(authors)
}

func (g *GraphAngelfish) CommitNeedsSupportCertificate(name string, view int, threshold int) bool {
	total := len(g.VoteAuthorsByViewTarget[view][name])
	if total < threshold {
		return false
	}
	return g.VertexVoteCountTo(name, view) < threshold
}

type CommitAndJumpAngelfish struct {
	Lock  sync.RWMutex
	Graph *GraphAngelfish
	TCs   map[int]*QCBase
	NVCs  map[int]*QCBase
	CommitAnchorBase
	JumpCase         map[int]int //1 leader or 2 tc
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

func NewCommitAndJumpAngelfish(n, f int, database component.Database, thresSign *thressign.ThresSignContext, certStore *VerifiedCertStore, logger *log.Logger, logLevel int) *CommitAndJumpAngelfish {
	if certStore == nil {
		certStore = NewVerifiedCertStore()
	}
	return &CommitAndJumpAngelfish{
		Graph:            NewGraphAngelfish(n, logLevel, logger),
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

func (c *CommitAndJumpAngelfish) SetLeaderSelectionMode(mode string) {
	c.Lock.Lock()
	defer c.Lock.Unlock()
	c.leaderSelection = component.NormalizeLeaderSelectionMode(mode)
}

func (c *CommitAndJumpAngelfish) AddNode(name string, nodeHash hashTools.Hash, node *NodeAngelfish, qc *QC) ([]string, error) {
	c.Lock.Lock()
	defer c.Lock.Unlock()
	if node == nil {
		var err error
		node, err = LoadNodeAngelfishFromDatabase(c.database, nodeHash)
		if err != nil {
			log.Println(err)
			return nil, err
		}
	}
	var err error
	nodeHash, err = validateNodeAngelfishHash(nodeHash, node)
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
		if err := ValidateNodeAngelfishRefs(node, c.thresSign, c.certStore); err != nil {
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

func (c *CommitAndJumpAngelfish) AddFirstMsgVote(name string, nodeHash hashTools.Hash, node *NodeAngelfish) error {
	c.Lock.Lock()
	defer c.Lock.Unlock()
	if node == nil {
		var err error
		node, err = LoadNodeAngelfishFromDatabase(c.database, nodeHash)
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
	nodeHash, err = validateNodeAngelfishHash(nodeHash, node)
	if err != nil {
		return err
	}
	key := newValidationKey(name, nodeHash)
	if _, ok := c.validatedRefNode[key]; !ok {
		if err := ValidateNodeAngelfishRefs(node, c.thresSign, c.certStore); err != nil {
			return err
		}
		c.validatedRefNode[key] = struct{}{}
	}
	c.Graph.AddFirstMsgVote(node, name)
	return nil
}

func (c *CommitAndJumpAngelfish) AddTC(view int, tc *QCBase) {
	c.Lock.Lock()
	defer c.Lock.Unlock()
	c.TCs[view] = tc
}

func (c *CommitAndJumpAngelfish) AddNVC(view int, nvc *QCBase) {
	c.Lock.Lock()
	defer c.Lock.Unlock()
	c.NVCs[view] = nvc
}

func (c *CommitAndJumpAngelfish) AddSupport(msg *SupportMessage) bool {
	if msg == nil {
		return false
	}
	c.Lock.Lock()
	defer c.Lock.Unlock()
	target := ""
	if msg.Round > 1 && (msg.Type == SUPPORT_CVC || msg.Vote) {
		target = GetCBCName(msg.Round-1, c.GetAnchorLocked(msg.Round-1))
	}
	return c.Graph.AddSupport(msg, target)
}

func (c *CommitAndJumpAngelfish) CanJump(view int, curState *AngelfishState) (bool, *AngelfishState) {
	c.Lock.Lock()
	defer c.Lock.Unlock()
	if view < curState.view {
		return false, nil
	}
	anchor := c.GetAnchorLocked(view)
	expectedProposers := AngelfishExpectedProposerCount(view, c.n, c.leaderSelection)
	certThreshold := expectedProposers - c.f
	if certThreshold < 0 {
		certThreshold = 0
	}
	flag1 := c.Graph.HasEnoughRoundEntry(view, c.n-c.f)
	flagCert := c.Graph.HasEnoughCertifiedProposers(view, certThreshold)
	_, flag2 := c.Graph.SeeHistory[GetCBCName(view, anchor)]
	_, flag3 := c.TCs[view]
	switch curState.af_state {
	case AF_PROPOSE, AF_PROPOSESENT, AF_SUPPORT, AF_SUPPORTSENT, AF_TIMEOUT, AF_TIMEOUTSENT:
		if flag1 && flagCert {
			if flag2 {
				c.JumpCase[view+1] = 1
				return true, NewAngelfishState(view+1, AF_PROPOSE)
			} else if flag3 {
				c.JumpCase[view+1] = 2
				return true, NewAngelfishState(view+1, AF_PROPOSE)
			}
		}
	}
	return false, nil
}

func (c *CommitAndJumpAngelfish) CanCommit(view int) (bool, string) {
	anchor := c.GetAnchor(view)
	c.Lock.RLock()
	anchorName := GetCBCName(view, anchor)
	if _, ok := c.Graph.SeeHistory[anchorName]; !ok {
		c.Lock.RUnlock()
		return false, anchorName
	}
	result := c.Graph.HasEnoughVoteTo(anchorName, view+1, c.n, c.n-c.f)
	c.Lock.RUnlock()
	if c.logLevel > 4 {
		c.log.Println("[DEBUG] CanCommit", result, anchorName, c.Graph.GetFMVPerView(view+1, c.n))
	}
	return result, anchorName
}

func (c *CommitAndJumpAngelfish) DeliveredCount(view int) int {
	c.Lock.RLock()
	defer c.Lock.RUnlock()
	return c.Graph.SeenCountByView[view]
}

func (c *CommitAndJumpAngelfish) CommitNeedsCVC(view int) bool {
	anchor := c.GetAnchor(view)
	c.Lock.RLock()
	defer c.Lock.RUnlock()
	anchorName := GetCBCName(view, anchor)
	return c.Graph.CommitNeedsSupportCertificate(anchorName, view+1, c.n-c.f)
}

func (c *CommitAndJumpAngelfish) GetAnchor(view int) int {
	c.Lock.RLock()
	defer c.Lock.RUnlock()
	a := c.GetAnchorLocked(view)
	return a
}

func (c *CommitAndJumpAngelfish) GetAnchorLocked(view int) int {
	return LeaderForView(view, c.n, c.leaderSelection)
}

func (c *CommitAndJumpAngelfish) HasAnchor(view int) bool {
	if view <= 0 {
		return false
	}
	c.Lock.RLock()
	defer c.Lock.RUnlock()
	anchorName := GetCBCName(view, c.GetAnchorLocked(view))
	_, ok := c.Graph.SeeHistory[anchorName]
	return ok
}

func (c *CommitAndJumpAngelfish) GetNodeHead(view int) ([]*NodeRef, []*NodeRef, *QCBase, *QCBase) {
	c.Lock.RLock()
	defer c.Lock.RUnlock()
	if view > 1 {
		if c.JumpCase[view] == 1 {
			strongEdge := c.Graph.GetNodeRefPerView(view-1, c.n)
			weakEdge := c.Graph.SelectWeakEdges(strongEdge, view, c.f)
			return strongEdge, weakEdge, nil, nil
		}
		if c.JumpCase[view] == 2 {
			strongEdge := c.Graph.GetNonAnchorNodeRefPerView(view-1, c.n, c.GetAnchorLocked(view-1))
			weakEdge := c.Graph.SelectWeakEdges(strongEdge, view, c.f)
			tc, _ := c.TCs[view-1]
			nvc := c.NVCs[view-1]
			return strongEdge, weakEdge, tc, nvc
		}
	}
	return nil, nil, nil, nil
}

func (c *CommitAndJumpAngelfish) GetRoundTimeout(base time.Duration, view int) time.Duration {
	c.Lock.RLock()
	defer c.Lock.RUnlock()
	if c.JumpCase[view] == 2 {
		return base + time.Second
	}
	return base
}

func (c *CommitAndJumpAngelfish) PrintGraph() map[string]map[string]bool {
	c.Lock.RLock()
	defer c.Lock.RUnlock()
	return c.Graph.AdjList
}

func (c *CommitAndJumpAngelfish) CommitAnchor(name string, proposal component.Proposal) {
	c.Lock.Lock()
	toCommit := c.AddAndGetToCommit(name, &c.Graph.GraphBase)
	for _, name := range toCommit {
		node, ok := c.Graph.Node[name]
		if !ok {
			log.Println("node not found in graph", name)
			nodeHash := c.Graph.NodeDigests[name].NodeHash
			var err error
			node, err = LoadNodeAngelfishFromDatabase(c.database, nodeHash)
			if err != nil {
				log.Println("database err", err)
			}
		}

		c.log.Println("[INFO] commit", name)
		_, view, _, _ := ExtractName(name)
		go func(data []byte, view int, vertex string) {
			if observer, ok := proposal.(interface {
				CommitVertexWithInfo([]byte, int, string, string)
			}); ok {
				observer.CommitVertexWithInfo(data, view, "Angelfish", vertex)
			} else {
				component.CommitProposalWithInfo(proposal, data, view)
			}
		}(node.Proposal, view, name)
	}
	c.Lock.Unlock()
}
