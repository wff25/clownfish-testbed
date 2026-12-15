package dag

import (
	"bytes"
	"encoding/gob"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"sort"
	"sync"

	"clownfish/src/byzantine"
	"clownfish/src/consensus/component"
	"clownfish/src/utils/hashTools"
	"clownfish/src/utils/serialize"
	thressign "clownfish/src/utils/thresSign"
)

func init() {
	gob.Register(&Node{})
	gob.Register(&NodeSailfish{})
	serialize.Serialize(NodeMessageBase{})
	serialize.Serialize(CBCMessage{})
}

const (
	CBC_PROPOSE TYPE = iota
	CBC_PROPOSE_ECHO
	CBC_PREPARE
	CBC_FETCH_REQ
	CBC_FETCH_RESP
	LastType
)

type CBCMessage struct {
	From int
	NodeMessageBase
	Type          TYPE
	Node          HashNode
	Justify       *QC
	SignShare     thressign.SignShare
	verifiedToken any
	verifiedBase  []byte
	verifiedShare []byte
	verifiedFrom  int
}

func newCBCMessage(from int, cbcId string, msgType TYPE, nodeHash hashTools.Hash, node HashNode, justify *QC, signShare thressign.SignShare) *CBCMessage {
	base := newNodeMessageBase(cbcId, nodeHash)
	return &CBCMessage{
		From:            from,
		NodeMessageBase: *base,
		Type:            msgType,
		Node:            node,
		Justify:         justify,
		SignShare:       signShare,
	}
}

func NewCBCMessage(from int, cbcId string, msgType TYPE, nodeHash hashTools.Hash, node HashNode, justify *QC, signShare thressign.SignShare) *CBCMessage {
	return newCBCMessage(from, cbcId, msgType, nodeHash, node, justify, signShare)
}

func isFastDroppableDuplicate(msgType TYPE) bool {
	switch msgType {
	case CBC_PROPOSE, CBC_PROPOSE_ECHO, CBC_PREPARE, CBC_FETCH_RESP:
		return true
	default:
		return false
	}
}

type QC struct {
	NodeMessageBase
	QC thressign.Signature
}

func NewQC(nodeId string, nodeHash hashTools.Hash, qc thressign.Signature) *QC {
	return &QC{
		NodeMessageBase: *newNodeMessageBase(nodeId, nodeHash),
		QC:              qc,
	}
}

func (qc *QC) GetID() string {
	return qc.NodeMessageBase.NodeId
}

type CBCState struct {
	FirstMessageReceived bool
	ConseunsusDone       bool
	DataFetchingDone     bool
}

type CBCHandler struct {
	leaderSelection   string
	censorship        byzantine.Config
	censorshipEnabled bool
	optimistic        optimisticCBC
	sync.RWMutex
	I      int
	N      int
	F      int
	Leader int
	CBCId  string
	State  *CBCState

	messages          map[TYPE]map[int]*CBCMessage
	acceptedEchoOrder []int

	thresSign        *thressign.ThresSignContext
	database         component.Database
	persistence      *component.AsyncPersistence
	nodeHash         hashTools.Hash
	verifiedBodyHash hashTools.Hash
	deliveryRecorded bool
	consumed         cbcConsumedProgress
	proposedNode     *NodeSailfish
	fetchCandidates  map[int]bool
	nodeQC           *QC
	certStore        *VerifiedCertStore
	echoSent         bool
	requestedPeers   map[int]bool
	bodyDone         chan struct{}
	bodyDoneOnce     sync.Once

	doneChannel chan string

	observer component.ProposalObserver
	view     int
	isAnchor bool

	logLevel int
	log      *log.Logger
}

func NewCBCHandler(i int, n int, f int, leader int, cbcid string, thresSign *thressign.ThresSignContext, database component.Database, persistence *component.AsyncPersistence, doneChannel chan string, observer component.ProposalObserver, certStore *VerifiedCertStore, logger *log.Logger, logLevel int, leaderSelection ...string) *CBCHandler {
	msgs := make(map[TYPE]map[int]*CBCMessage)
	for i := 0; i < int(LastType); i++ {
		msgs[TYPE(i)] = make(map[int]*CBCMessage)
	}
	view, isAnchor := vertexMetadata(cbcid, n, leaderSelectionMode(leaderSelection))

	if certStore == nil {
		certStore = NewVerifiedCertStore()
	}

	certStore.bindVerifier(thresSign)
	certStore.setCommittee(n)
	return &CBCHandler{
		leaderSelection: leaderSelectionMode(leaderSelection),
		I:               i,
		N:               n,
		F:               f,
		CBCId:           cbcid,
		Leader:          leader,
		State: &CBCState{
			FirstMessageReceived: false,
			ConseunsusDone:       false,
			DataFetchingDone:     false,
		},
		messages:        msgs,
		thresSign:       thresSign,
		database:        database,
		persistence:     persistence,
		nodeHash:        nil,
		proposedNode:    nil,
		fetchCandidates: make(map[int]bool),
		nodeQC:          nil,
		certStore:       certStore,
		echoSent:        false,
		requestedPeers:  make(map[int]bool),
		bodyDone:        make(chan struct{}),
		doneChannel:     doneChannel,

		observer: observer,
		view:     view,
		isAnchor: isAnchor,

		logLevel: logLevel,
		log:      logger,
	}
}

func leaderSelectionMode(values []string) string {
	if len(values) == 0 {
		return component.LeaderSelectionDefault
	}
	return values[0]
}

func vertexMetadata(cbcid string, n int, mode string) (int, bool) {
	metaName, view, proposer, _ := ExtractName(cbcid)
	return view, metaName == "cbc" && proposer == LeaderForView(view, n, mode)
}

func (cbc *CBCHandler) observeProposal(node *NodeSailfish) {
	if cbc.observer == nil || node == nil || !node.HasInlineProposal() {
		return
	}
	cbc.observer.ObserveProposal(node.Proposal)
}

func (cbc *CBCHandler) rejectQC(reason string) (*QC, bool) {
	if cbc.log != nil && cbc.logLevel > 0 {
		cbc.log.Println("[ERROR] CBC QC rejected:", reason)
	}
	return nil, false
}

func (cbc *CBCHandler) generateQC(msgs map[int]*CBCMessage) (*QC, bool) {
	if len(msgs) < cbc.N-cbc.F {
		return cbc.rejectQC("insufficient CBC quorum")
	}
	cbc.RLock()
	nmb := cbc.messageBase(append(hashTools.Hash(nil), cbc.nodeHash...))
	order := append([]int(nil), cbc.acceptedEchoOrder...)
	cbc.RUnlock()
	base := nmb.MessageBaseBytes()
	authBase, scopeErr := cbc.thresSign.AuthBytes(CBCDomain, base)
	if scopeErr != nil {
		return cbc.rejectQC(scopeErr.Error())
	}
	tokens := make([]any, 0, len(msgs))
	for _, id := range order {
		msg, ok := msgs[id]
		if !ok || msg == nil || msg.From != id || !bytes.Equal(msg.verifiedBase, base) || !bytes.Equal(msg.verifiedShare, msg.SignShare) || msg.verifiedFrom != id {
			return cbc.rejectQC("invalid admitted share receipt")
		}
		tokens = append(tokens, msg.verifiedToken)
	}
	if len(tokens) != len(msgs) {
		return cbc.rejectQC("accepted order and quorum collection differ")
	}
	sign, err := cbc.thresSign.CBC.CombineVerified(authBase, tokens)
	if err != nil {
		return cbc.rejectQC("combine or final verification: " + err.Error())
	}
	return &QC{NodeMessageBase: *nmb, QC: sign}, true
}

func (cbc *CBCHandler) CBCMessageToBroadcastSendList(msg *CBCMessage) []*SendTuple {
	result := newBroadcastSendList(serialize.Serialize(*msg), cbc.N)
	return result
}

func (cbc *CBCHandler) CBCMessageToSendList(msg *CBCMessage, to int) []*SendTuple {
	result := []*SendTuple{newSendTuple(to, serialize.Serialize(*msg))}
	return result
}

func (cbc *CBCHandler) getFetchCandidatesLocked() []int {
	result := make([]int, 0, len(cbc.fetchCandidates))
	for id := range cbc.fetchCandidates {
		result = append(result, id)
	}
	sort.Ints(result)
	return result
}

func (cbc *CBCHandler) addFetchCandidateLocked(from int) {
	cbc.fetchCandidates[from] = true
}

func (cbc *CBCHandler) BuildFetchRequest() ([]byte, error) {
	cbc.RLock()
	defer cbc.RUnlock()
	if cbc.nodeHash == nil {
		return nil, errors.New("fetch request: missing node hash")
	}
	msg := cbc.newMessage(cbc.I, cbc.CBCId, CBC_FETCH_REQ, cbc.nodeHash, nil, nil, nil)
	return serialize.Serialize(*msg), nil
}

func (cbc *CBCHandler) NeedsFetch() bool {
	cbc.RLock()
	defer cbc.RUnlock()
	return cbc.State.ConseunsusDone && !cbc.State.DataFetchingDone && cbc.nodeHash != nil
}

func (cbc *CBCHandler) GetFetchCandidates() []int {
	cbc.RLock()
	defer cbc.RUnlock()
	return cbc.getFetchCandidatesLocked()
}

func (cbc *CBCHandler) BroadcastDone() {
	cbc.doneChannel <- cbc.CBCId
}

func (cbc *CBCHandler) prepareEcho() (*CBCMessage, error) {
	cbc.Lock()
	if cbc.echoSent || !cbc.State.FirstMessageReceived || !cbc.State.DataFetchingDone || cbc.nodeHash == nil {
		cbc.Unlock()
		return nil, nil
	}
	cbc.echoSent = true
	nodeHash := append(hashTools.Hash(nil), cbc.nodeHash...)
	cbc.Unlock()

	signShare, err := cbc.thresSign.SignFor(CBCDomain, cbc.messageBase(nodeHash).MessageBaseBytes())
	if err != nil {
		cbc.Lock()
		cbc.echoSent = false
		cbc.Unlock()
		return nil, err
	}

	return cbc.newMessage(cbc.I, cbc.CBCId, CBC_PROPOSE_ECHO, nodeHash, nil, nil, signShare), nil
}

func hashOrNil(hash hashTools.Hash) string {
	if len(hash) == 0 {
		return "<nil>"
	}
	return hash.String()
}

func (cbc *CBCHandler) logNodeHashMismatch(stage string, msg *CBCMessage, expected hashTools.Hash, node *NodeSailfish, actual hashTools.Hash) {
	if cbc.log == nil || node == nil {
		return
	}

	msgFrom := -1
	msgType := stage
	if msg != nil {
		msgFrom = msg.From
		msgType = fmt.Sprintf("%d", msg.Type)
	}

	cbc.RLock()
	localNodeHash := append(hashTools.Hash(nil), cbc.nodeHash...)
	var localProposedHash hashTools.Hash
	if cbc.proposedNode != nil {
		localProposedHash = cbc.proposedNode.Hash()
	}
	cbc.RUnlock()

	cbc.log.Printf(
		"[ERROR] %s cbc_id=%s local_node=%d msg_from=%d msg_type=%s expected_msg_node_hash=%s recomputed_node_hash=%s has_inline_proposal=%t proposal_hash=%s proposal_size=%d strong_edge_count=%d weak_edge_count=%d has_tc=%t has_nvc=%t local_cbc_node_hash=%s local_proposed_node_hash=%s",
		stage,
		cbc.CBCId,
		cbc.I,
		msgFrom,
		msgType,
		hashOrNil(expected),
		hashOrNil(actual),
		node.HasInlineProposal(),
		hashOrNil(node.ProposalHash),
		node.ProposalSize,
		len(node.StrongEdge),
		len(node.WeakEdge),
		node.TC != nil,
		node.NVC != nil,
		hashOrNil(localNodeHash),
		hashOrNil(localProposedHash),
	)
}

func (cbc *CBCHandler) assertNodeHashMatch(stage string, node *NodeSailfish, expected hashTools.Hash) error {
	if node == nil || len(expected) == 0 {
		return nil
	}
	actual := node.Hash()
	if expected.Equal(actual) {
		return nil
	}
	cbc.logNodeHashMismatch(stage, nil, expected, node, actual)
	return fmt.Errorf("%s: invalid node hash", stage)
}

func (cbc *CBCHandler) validateHeaderNode(node *NodeSailfish) error {
	if node == nil {
		return errors.New("proposal: missing node")
	}
	if len(node.ProposalHash) == 0 {
		return errors.New("proposal: missing proposal hash")
	}
	if cbc.nodeHash != nil && !cbc.nodeHash.Equal(node.Hash()) {
		return errors.New("proposal: header digest mismatch")
	}
	return nil
}

func (cbc *CBCHandler) validateFetchedNode(node *NodeSailfish) error {
	if err := cbc.validateHeaderNode(node); err != nil {
		return err
	}
	if err := cbc.validateRecoveryCertificates(node); err != nil {
		return err
	}
	if !node.HasInlineProposal() {
		return errors.New("fetch response: missing inline payload")
	}
	if !hashTools.Sha256(node.Proposal).Equal(node.ProposalHash) {
		return errors.New("fetch response: proposal hash mismatch")
	}
	if err := validateSailfishVertex(cbc.CBCId, node, cbc.N, cbc.F, cbc.leaderSelection, true); err != nil {
		return err
	}
	refsErr := ValidateNodeSailfishRefs(node, cbc.thresSign, cbc.certStore)
	if err := refsErr; err != nil {
		return err
	}
	return nil
}

func (cbc *CBCHandler) persistNode(nodeHash hashTools.Hash, snapshot *NodeSailfish) {
	if len(nodeHash) == 0 || snapshot == nil {
		return
	}
	if cbc.persistence != nil {
		cbc.persistence.Submit(nodeHash, snapshot)

		return
	}
	cbc.database.Put(nodeHash, serialize.Serialize(snapshot))
}

func (cbc *CBCHandler) HandlePropose(msg CBCMessage) ([]*SendTuple, error) {
	if err := cbc.verifyMessage(&msg); err != nil {
		return nil, err
	}
	return cbc.handleProposeValidated(msg)
}

func (cbc *CBCHandler) handleProposeValidated(msg CBCMessage) ([]*SendTuple, error) {
	if msg.NodeId != cbc.CBCId || msg.From != cbc.Leader {
		return nil, errors.New("proposal: instance/proposer mismatch")
	}
	cbc.RLock()
	pinned := append(hashTools.Hash(nil), cbc.nodeHash...)
	certified := cbc.State.ConseunsusDone
	cbc.RUnlock()
	if certified && !pinned.Equal(msg.NodeHash) {
		return nil, errors.New("proposal: certified hash conflict")
	}
	node, ok := msg.Node.(*NodeSailfish)
	if !ok {
		return nil, errors.New("proposal: invalid node type")
	}
	header := node.HeaderOnly()
	headerHash := header.Hash()
	if len(msg.NodeHash) == 0 {
		msg.NodeHash = headerHash
	}
	if !msg.NodeHash.Equal(headerHash) {
		cbc.logNodeHashMismatch("proposal: invalid node hash", &msg, msg.NodeHash, node, node.Hash())
		return nil, errors.New("proposal: invalid node hash")
	}

	var inlineNode *NodeSailfish
	if node.HasInlineProposal() {
		inlineNode = node.Clone()
		if err := cbc.assertNodeHashMatch("proposal: inline payload snapshot", inlineNode, msg.NodeHash); err != nil {
			return nil, err
		}
	}
	if inlineNode == nil {
		return nil, errors.New("proposal: first CBC_PROPOSE requires complete vertex payload")
	}

	recvFirstTime := false
	var persistSnapshot *NodeSailfish
	var persistHash hashTools.Hash
	cbc.Lock()
	if cbc.State.ConseunsusDone && !cbc.nodeHash.Equal(msg.NodeHash) {
		cbc.Unlock()
		return nil, errors.New("proposal: certified hash conflict")
	}
	if _, ok := cbc.messages[msg.Type][msg.From]; !ok {
		cbc.messages[msg.Type][msg.From] = &msg
		recvFirstTime = true
		cbc.State.FirstMessageReceived = true
		cbc.nodeHash = append(hashTools.Hash(nil), msg.NodeHash...)
		cbc.addFetchCandidateLocked(msg.From)
		if cbc.proposedNode == nil || !cbc.proposedNode.HasInlineProposal() {
			cbc.proposedNode = header
		}
		if inlineNode != nil {
			cbc.proposedNode = inlineNode

			cbc.finishValidatedBodyLocked()
			persistSnapshot = inlineNode
		} else {
			persistSnapshot = header
		}
		persistHash = append(hashTools.Hash(nil), msg.NodeHash...)
	}
	currentNode := cbc.proposedNode
	cbc.Unlock()

	if !recvFirstTime {
		return nil, nil
	}
	cbc.persistNode(persistHash, persistSnapshot)
	cbc.observeProposal(currentNode)
	go cbc.BroadcastDone()

	echoMsg, err := cbc.prepareEcho()

	if err != nil || echoMsg == nil {
		return nil, err
	}
	return cbc.CBCMessageToSendList(echoMsg, msg.From), nil
}

func (cbc *CBCHandler) HandlePrepare(msg CBCMessage) ([]*SendTuple, error) {
	if msg.From != cbc.Leader {
		return nil, nil
	}
	if msg.NodeId != cbc.CBCId || msg.Justify == nil || msg.Justify.NodeId != msg.NodeId || !msg.Justify.NodeHash.Equal(msg.NodeHash) {
		return nil, errors.New("prepare: instance/certificate mismatch")
	}
	alreadyVerified := cbc.certStore.matches(msg.Justify, cbc.thresSign)
	if !alreadyVerified {
		if err := ValidateNodeQC(cbc.CBCId, msg.NodeHash, msg.Justify, cbc.thresSign); err != nil {
			return nil, err
		}
	}
	if !alreadyVerified {
		cbc.certStore.PutVerifiedQC(msg.Justify)
	}
	if err := cbc.InstallVerifiedQC(msg.Justify); err != nil {
		return nil, err
	}
	cbc.Lock()
	msg.Justify = cbc.nodeQC
	cbc.messages[CBC_PREPARE][msg.From] = &msg
	cbc.addFetchCandidateLocked(cbc.Leader)
	cbc.Unlock()
	return nil, nil
}

func (cbc *CBCHandler) HandleFetchReq(msg CBCMessage) ([]*SendTuple, error) {
	cbc.RLock()
	if msg.NodeId != cbc.CBCId || !msg.NodeHash.Equal(cbc.nodeHash) || !cbc.State.DataFetchingDone || cbc.proposedNode == nil || !cbc.proposedNode.HasInlineProposal() {
		cbc.RUnlock()
		return nil, nil
	}
	node := cbc.proposedNode.Clone()
	nodeHash := append(hashTools.Hash(nil), cbc.nodeHash...)
	cbc.RUnlock()
	if err := cbc.assertNodeHashMatch("fetch response: local state", node, nodeHash); err != nil {
		return nil, err
	}

	resp := cbc.newMessage(cbc.I, cbc.CBCId, CBC_FETCH_RESP, nodeHash, node, nil, nil)
	return cbc.CBCMessageToSendList(resp, msg.From), nil
}

func (cbc *CBCHandler) HandleFetchResp(msg CBCMessage) ([]*SendTuple, error) {
	cbc.RLock()
	authorized := msg.NodeId == cbc.CBCId && cbc.State.ConseunsusDone && cbc.nodeQC != nil && cbc.nodeHash.Equal(msg.NodeHash) && cbc.requestedPeers[msg.From]
	cbc.RUnlock()
	if !authorized {
		return nil, errors.New("fetch response: unsolicited or uncertified instance/hash/peer")
	}
	node, ok := msg.Node.(*NodeSailfish)
	if !ok {
		return nil, errors.New("fetch response: invalid node type")
	}
	if err := cbc.validateFetchedNode(node); err != nil {
		return nil, err
	}
	frozenNode := node.Clone()
	if err := cbc.assertNodeHashMatch("fetch response: accepted payload", frozenNode, msg.NodeHash); err != nil {
		return nil, err
	}

	recvFirstTime := false
	cbc.Lock()
	cbc.addFetchCandidateLocked(msg.From)
	if !cbc.State.DataFetchingDone {
		cbc.proposedNode = frozenNode
		cbc.finishValidatedBodyLocked()
		cbc.database.Put(msg.NodeHash, serialize.Serialize(frozenNode))
		recvFirstTime = true
	}
	currentNode := cbc.proposedNode
	cbc.Unlock()

	var sends []*SendTuple
	if recvFirstTime {
		cbc.observeProposal(currentNode)
		go cbc.BroadcastDone()
	}
	echoMsg, err := cbc.prepareEcho()
	if err != nil {
		return nil, err
	}
	if echoMsg != nil {
		sends = append(sends, cbc.CBCMessageToSendList(echoMsg, cbc.Leader)...)
	}
	return sends, nil
}

func (cbc *CBCHandler) HandleMessage(msgBytes []byte) ([]*SendTuple, error) {
	return cbc.handleWireMessage(msgBytes, 0, "", false)
}

// HandleMessageFrom binds the authenticated transport source to the CBC envelope.
func (cbc *CBCHandler) HandleMessageFrom(msgBytes []byte, from int, instance string) ([]*SendTuple, error) {
	return cbc.handleWireMessage(msgBytes, from, instance, true)
}

func (cbc *CBCHandler) handleWireMessage(msgBytes []byte, from int, instance string, authenticated bool) ([]*SendTuple, error) {
	var msg CBCMessage
	if err := serialize.Deserialize(msgBytes, &msg); err != nil {
		cbc.log.Println("Deserialize err", err)
		return nil, err
	}
	if authenticated && (msg.From != from || instance != cbc.CBCId || msg.NodeId != instance) {
		return nil, errors.New("CBC envelope mismatch")
	}

	if msg.Type == CBC_PROPOSE_ECHO {
		return cbc.HandleProposeEcho(msg)
	}
	if cbc.hasFastDroppableDuplicate(&msg) {
		return nil, nil
	}
	if err := cbc.verifyMessage(&msg); err != nil {
		cbc.log.Println("Message from", msg.From, "failed to verify:", err)
		return nil, err
	}

	switch msg.Type {
	case CBC_PROPOSE:
		return cbc.handleProposeValidated(msg)
	case CBC_PREPARE:
		return cbc.HandlePrepare(msg)
	case CBC_FETCH_REQ:
		return cbc.HandleFetchReq(msg)
	case CBC_FETCH_RESP:
		return cbc.HandleFetchResp(msg)
	default:
		return nil, nil
	}
}

func (cbc *CBCHandler) hasFastDroppableDuplicate(msg *CBCMessage) bool {
	if msg == nil || !isFastDroppableDuplicate(msg.Type) {
		return false
	}
	cbc.RLock()
	defer cbc.RUnlock()
	bySender, ok := cbc.messages[msg.Type]
	if !ok {
		return false
	}
	_, exists := bySender[msg.From]
	return exists
}

func (cbc *CBCHandler) Propose(node HashNode) ([]byte, error) {
	fullNode, ok := node.(*NodeSailfish)
	if !ok {
		return nil, errors.New("proposal: invalid node type")
	}
	if fullNode == nil {
		return nil, errors.New("proposal: invalid node type")
	}
	frozenFull := fullNode.Clone()
	fullHash := frozenFull.Hash()
	if !nodeHasCompleteBody(frozenFull) {
		return nil, errors.New("proposal: invalid proposal hash or length")
	}
	if err := cbc.assertNodeHashMatch("proposal: local full snapshot", frozenFull, fullHash); err != nil {
		return nil, err
	}
	cbc.Lock()
	if cbc.State.ConseunsusDone && !cbc.nodeHash.Equal(fullHash) {
		cbc.Unlock()
		return nil, errors.New("proposal: certified hash conflict")
	}
	cbc.nodeHash = fullHash
	cbc.proposedNode = frozenFull

	cbc.finishValidatedBodyLocked()
	cbc.addFetchCandidateLocked(cbc.I)
	nodeBytes := serialize.Serialize(frozenFull)
	if observer, ok := cbc.observer.(component.DirectPayloadObserver); ok {
		observer.VertexSerialized(cbc.CBCId, fullHash, len(nodeBytes), len(frozenFull.Proposal))
	}
	cbc.database.Put(cbc.nodeHash, nodeBytes)
	cbc.Unlock()
	cbc.observeProposal(frozenFull)

	returnMsg := cbc.newMessage(cbc.I, cbc.CBCId, CBC_PROPOSE, fullHash, frozenFull, nil, nil)
	return serialize.Serialize(*returnMsg), nil
}

func (cbc *CBCHandler) ProposeFull(node HashNode) ([]byte, error) {
	fullNode, ok := node.(*NodeSailfish)
	if !ok {
		return nil, errors.New("proposal: invalid node type")
	}
	if fullNode == nil {
		return nil, errors.New("proposal: invalid node type")
	}
	frozenFull := fullNode.Clone()
	fullHash := frozenFull.Hash()
	if !nodeHasCompleteBody(frozenFull) {
		return nil, errors.New("proposal: invalid proposal hash or length")
	}
	if err := cbc.assertNodeHashMatch("proposal: local full snapshot", frozenFull, fullHash); err != nil {
		return nil, err
	}
	cbc.Lock()
	if cbc.State.ConseunsusDone && !cbc.nodeHash.Equal(fullHash) {
		cbc.Unlock()
		return nil, errors.New("proposal: certified hash conflict")
	}
	cbc.nodeHash = fullHash
	cbc.proposedNode = frozenFull

	cbc.finishValidatedBodyLocked()
	cbc.addFetchCandidateLocked(cbc.I)
	nodeBytes := serialize.Serialize(frozenFull)
	if observer, ok := cbc.observer.(component.DirectPayloadObserver); ok {
		observer.VertexSerialized(cbc.CBCId, fullHash, len(nodeBytes), len(frozenFull.Proposal))
	}
	cbc.database.Put(cbc.nodeHash, nodeBytes)
	cbc.Unlock()
	cbc.observeProposal(frozenFull)

	returnMsg := cbc.newMessage(cbc.I, cbc.CBCId, CBC_PROPOSE, fullHash, frozenFull, nil, nil)
	return serialize.Serialize(*returnMsg), nil
}

func (cbc *CBCHandler) GetState() string {
	cbc.RLock()
	defer cbc.RUnlock()
	jsonBytes, _ := json.Marshal(cbc.State)
	return string(jsonBytes)
}

func (cbc *CBCHandler) GetNodeHash() hashTools.Hash {
	cbc.RLock()
	defer cbc.RUnlock()
	return cloneHash(cbc.nodeHash)
}

func (cbc *CBCHandler) GetNodeQC() (*QC, bool) {
	cbc.RLock()
	defer cbc.RUnlock()
	if cbc.nodeQC != nil {
		return cloneQC(cbc.nodeQC), true
	}
	return nil, false
}

func (cbc *CBCHandler) GetNode() (*NodeSailfish, bool) {
	cbc.RLock()
	defer cbc.RUnlock()
	if cbc.State.DataFetchingDone && cbc.proposedNode != nil {
		return cbc.proposedNode.Clone(), true
	}
	return nil, false
}

func (cbc *CBCHandler) verifyMessage(msg *CBCMessage) error {

	if msg.NodeId != cbc.CBCId || msg.From < 0 || msg.From >= cbc.N {
		return errors.New("CBC instance/member mismatch")
	}
	if msg.Type == CBC_FETCH_RESP {
		cbc.RLock()
		authorized := cbc.State.ConseunsusDone && cbc.nodeQC != nil && cbc.nodeHash.Equal(msg.NodeHash) && cbc.requestedPeers[msg.From]
		cbc.RUnlock()
		if !authorized {
			return errors.New("fetch response: unsolicited or uncertified instance/hash/peer")
		}
	}
	if msg.Type == CBC_PROPOSE_ECHO {
		cbc.RLock()
		matches := len(cbc.nodeHash) > 0 && cbc.nodeHash.Equal(msg.NodeHash)
		cbc.RUnlock()
		if !matches {
			return errors.New("CBC ECHO does not match proposed vertex")
		}
		if cbc.thresSign == nil || cbc.thresSign.CBC == nil || msg.SignShare == nil {
			return errors.New("CBC ECHO missing signer or share")
		}
		committee := cbc.thresSign.CBC.Committee()
		if committee.N != cbc.N || !thressign.ValidThreshold(cbc.N, cbc.F, committee.Threshold) {
			return errors.New("CBC crypto context mismatch")
		}
	}
	if msg.Type != CBC_FETCH_REQ && msg.NodeHash == nil {
		return errors.New("sign: missing node hash")
	}

	if msg.SignShare != nil {
		var err error
		if msg.Type == CBC_PROPOSE_ECHO {
			authBase, scopeErr := cbc.thresSign.AuthBytes(CBCDomain, msg.MessageBaseBytes())
			if scopeErr != nil {
				return scopeErr
			}
			msg.verifiedToken, err = cbc.thresSign.CBC.VerifyShare(msg.From, authBase, msg.SignShare)
		} else {
			err = cbc.thresSign.VerifyShareFor(CBCDomain, msg.MessageBaseBytes(), msg.SignShare)
		}
		if err == nil && msg.Type == CBC_PROPOSE_ECHO {
			msg.verifiedBase = append([]byte(nil), msg.MessageBaseBytes()...)
			msg.verifiedShare = append([]byte(nil), msg.SignShare...)
			msg.SignShare = append(thressign.SignShare(nil), msg.SignShare...)
			msg.NodeHash = append(hashTools.Hash(nil), msg.NodeHash...)
			msg.verifiedFrom = msg.From
		}
		if err != nil {
			return errors.New("sign: invalid signature share")
		}
	}
	if msg.Justify != nil {
		if msg.Justify.NodeId != msg.NodeId || !msg.Justify.NodeHash.Equal(msg.NodeHash) {
			return errors.New("qc: justification does not match message base")
		}
		if msg.Type != CBC_PREPARE && cbc.thresSign.VerifyFor(CBCDomain, msg.Justify.MessageBaseBytes(), msg.Justify.QC) != nil {
			return errors.New("qc: invalid signature")
		}
	}

	switch msg.Type {
	case CBC_PROPOSE:
		if msg.From != cbc.Leader {
			return errors.New("proposal: proposer mismatch")
		}
		node, ok := msg.Node.(*NodeSailfish)
		if !ok {
			return errors.New("proposal: invalid node")
		}
		if err := cbc.validateRecoveryCertificates(node); err != nil {
			return err
		}
		actualHash := node.Hash()
		if !msg.NodeHash.Equal(actualHash) {
			cbc.logNodeHashMismatch("proposal: invalid node hash", msg, msg.NodeHash, node, actualHash)
			return errors.New("proposal: invalid node hash")
		}
		if !node.HasInlineProposal() || node.ProposalSize != len(node.Proposal) || !hashTools.Sha256(node.Proposal).Equal(node.ProposalHash) {
			return errors.New("proposal: invalid proposal hash")
		}
		if err := validateSailfishVertex(cbc.CBCId, node, cbc.N, cbc.F, cbc.leaderSelection, true); err != nil {
			return err
		}
		refsErr := ValidateNodeSailfishRefs(node, cbc.thresSign, cbc.certStore)
		if err := refsErr; err != nil {
			return err
		}
	case CBC_PROPOSE_ECHO:
		if msg.SignShare == nil {
			return errors.New("sign: missing signature share")
		}
	case CBC_PREPARE:
		if msg.Justify == nil {
			return errors.New("qc: missing justification")
		}
	case CBC_FETCH_REQ:
	case CBC_FETCH_RESP:
		node, ok := msg.Node.(*NodeSailfish)
		if !ok {
			return errors.New("fetch response: invalid node")
		}
		if err := cbc.validateRecoveryCertificates(node); err != nil {
			return err
		}
		actualHash := node.Hash()
		if !msg.NodeHash.Equal(actualHash) {
			cbc.logNodeHashMismatch("fetch response: invalid node hash", msg, msg.NodeHash, node, actualHash)
			return errors.New("fetch response: invalid node hash")
		}
		if !node.HasInlineProposal() {
			return errors.New("fetch response: missing payload")
		}
		if !hashTools.Sha256(node.Proposal).Equal(node.ProposalHash) {
			return errors.New("fetch response: invalid proposal hash")
		}
		if err := validateSailfishVertex(cbc.CBCId, node, cbc.N, cbc.F, cbc.leaderSelection, true); err != nil {
			return err
		}
		refsErr := ValidateNodeSailfishRefs(node, cbc.thresSign, cbc.certStore)
		if err := refsErr; err != nil {
			return err
		}
	}
	return nil
}

func (cbc *CBCHandler) messageBase(hash hashTools.Hash) *NodeMessageBase {
	return newNodeMessageBase(cbc.CBCId, hash)
}

func (cbc *CBCHandler) newMessage(from int, id string, typ TYPE, hash hashTools.Hash, node HashNode, qc *QC, share thressign.SignShare) *CBCMessage {
	return newCBCMessage(from, id, typ, hash, node, qc, share)
}
