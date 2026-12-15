package dag

import (
	"errors"
	"runtime"
	"strings"
	"sync"
	"time"

	"clownfish/src/byzantine"
	"clownfish/src/consensus/component"
	"clownfish/src/utils/serialize"
	timeoutcond "clownfish/src/utils/timeoutCond"
)

// ClassifyPrimaryMessage inspects the enclosed CBC message.
func ClassifyPrimaryMessage(payload []byte) byzantine.PrimaryMessageKind {
	var envelope Message
	if serialize.Deserialize(payload, &envelope) != nil {
		return byzantine.PrimaryMessageOther
	}
	var msg CBCMessage
	if serialize.Deserialize(envelope.MsgBytes, &msg) != nil || msg.NodeId != envelope.InstanceId {
		return byzantine.PrimaryMessageOther
	}
	kind, round, proposer, err := ExtractName(envelope.InstanceId)
	if err != nil || kind != "cbc" || round < 1 || proposer < 0 || envelope.InstanceId != GetCBCName(round, proposer) {
		return byzantine.PrimaryMessageOther
	}
	switch msg.Type {
	case CBC_PROPOSE:
		if msg.OECShare != nil {
			return byzantine.PrimaryCBCPropose
		}
		if node, ok := msg.Node.(*NodeClownfish); ok && node != nil {
			return byzantine.PrimaryCBCPropose
		}
	case CBC_PROPOSE_ECHO:
		if len(msg.SignShare) > 0 {
			return byzantine.PrimaryCBCEcho
		}
	case CBC_PREPARE:
		return byzantine.PrimaryCBCCertificate
	}
	return byzantine.PrimaryMessageOther
}

type network struct {
	network  *component.Network
	newround *newRoundAssist
	context  DAGBase

	cond     *timeoutcond.Cond
	handlers map[string]MsgHandler
	writeCh  chan *MessageTo

	cbcQueues        map[string]chan cbcQueuedMessage
	cbcWorkerGate    chan struct{}
	primaryFetcher   *component.PrimaryFetcher
	referencesQueued map[certStoreKey]bool
}

type cbcQueuedMessage struct {
	msg         Message
	referenceQC *QC
}

type cbcMessageHandler interface {
	MsgHandler
	isCBCHandler()
}

func (*CBCHandler) isCBCHandler() {}

func isCBCMessageHandler(handler MsgHandler) bool {
	_, ok := handler.(cbcMessageHandler)
	return ok
}

func newNetwork(base *component.Network, context DAGBase) *network {
	parallelism := runtime.GOMAXPROCS(0)
	if parallelism < 1 {
		parallelism = 1
	}
	result := &network{
		network:          base,
		context:          context,
		cond:             timeoutcond.NewCond(&sync.Mutex{}),
		handlers:         make(map[string]MsgHandler),
		writeCh:          make(chan *MessageTo),
		cbcQueues:        make(map[string]chan cbcQueuedMessage),
		cbcWorkerGate:    make(chan struct{}, parallelism),
		primaryFetcher:   component.NewPrimaryFetcher(4, 3, primaryFetchBatchTimeout),
		referencesQueued: make(map[certStoreKey]bool),
	}
	context.certStore.setReferenceSink(result.installReferenceQC)
	context.certStore.setBodySink(result.primaryFetcher.Cancel)
	return result
}

func (n *network) installReferenceQC(qc *QC) {
	if qc == nil {
		return
	}
	kind, round, proposer, err := ExtractName(qc.NodeId)
	if err != nil || kind != "cbc" || round < 1 || proposer < 0 || proposer >= n.N() || GetCBCName(round, proposer) != qc.NodeId {
		return
	}
	n.cond.L.Lock()
	key := newCertStoreKey(qc.NodeId, qc.NodeHash)
	if n.referencesQueued[key] {
		n.cond.L.Unlock()
		return
	}
	n.referencesQueued[key] = true
	n.cond.L.Unlock()
	n.enqueueCBC(qc.NodeId, cbcQueuedMessage{referenceQC: cloneQC(qc)})
}

func (n *network) I() int {
	return n.network.I()
}

func (n *network) N() int {
	return n.network.N()
}

func (n *network) Start() {
	go n.main()
	go n.writeLoop()
}

func (n *network) main() {
	for {
		msgBytes, from, err := n.network.Read()
		if err != nil {
			return
		}
		var msg Message
		if err := serialize.Deserialize(msgBytes, &msg); err != nil {
			continue
		}
		msg.From = from
		name := msg.InstanceId
		if strings.HasPrefix(name, "newround-") {
			if n.newround != nil {
				n.newround.enqueue(msg)
			}
			continue
		}
		broadcastHandler := n.getOrCreateHandler(name)
		if isCBCMessageHandler(broadcastHandler) {
			n.enqueueCBCMessage(name, msg)
			continue
		}
		var sendBytess []*SendTuple
		if recoveryHandler, ok := broadcastHandler.(interface {
			HandleMessageFrom([]byte, int, string) ([]*SendTuple, error)
		}); ok {
			sendBytess, err = recoveryHandler.HandleMessageFrom(msg.MsgBytes, msg.From, msg.InstanceId)
		} else if broadcastHandler != nil {
			sendBytess, err = broadcastHandler.HandleMessage(msg.MsgBytes)
		}
		if err != nil {
			n.context.log.Printf("[RECOVERY] instance=%s from=%d rejected: %v", msg.InstanceId, msg.From, err)
		}
		n.dispatchSendTuples(msg.InstanceId, sendBytess, err)
	}
}

func (n *network) enqueueCBCMessage(name string, msg Message) {
	n.enqueueCBC(name, cbcQueuedMessage{msg: msg})
}

func (n *network) enqueueCBC(name string, queued cbcQueuedMessage) {
	n.cond.L.Lock()
	queue, ok := n.cbcQueues[name]
	if !ok {
		queue = make(chan cbcQueuedMessage, 1024)
		n.cbcQueues[name] = queue
		go n.cbcActor(name, queue)
	}
	n.cond.L.Unlock()

	queue <- queued
}

func (n *network) cbcActor(name string, queue <-chan cbcQueuedMessage) {
	for queued := range queue {
		msg := queued.msg

		n.cbcWorkerGate <- struct{}{}

		handler := n.getOrCreateHandler(name)
		var sendBytess []*SendTuple
		var err error
		if queued.referenceQC != nil {
			if cbc, ok := handler.(*CBCHandler); ok {
				err = cbc.InstallVerifiedQC(queued.referenceQC)
			}
		} else if cbc, ok := handler.(*CBCHandler); ok {
			sendBytess, err = cbc.HandleMessageFrom(msg.MsgBytes, msg.From, msg.InstanceId)
		} else if handler != nil {
			sendBytess, err = handler.HandleMessage(msg.MsgBytes)
		}

		<-n.cbcWorkerGate
		n.dispatchSendTuples(msg.InstanceId, sendBytess, err)
	}
}

func (n *network) dispatchSendTuples(instanceID string, sendBytess []*SendTuple, _ error) {
	for _, SendTuple := range sendBytess {
		sendMsg := newMessage(n.I(), instanceID, SendTuple.SendBytes)

		go func() {

			messageTo := newMessageTo(sendMsg, SendTuple.To)

			n.writeCh <- messageTo
		}()
	}
}

func (n *network) writeLoop() {
	for {
		messageTo := <-n.writeCh

		n.Write(*messageTo.Msg, messageTo.To)
	}
}

func (n *network) getOrCreateHandler(name string) MsgHandler {
	n.cond.L.Lock()
	defer n.cond.L.Unlock()
	handler, ok := n.handlers[name]
	if !ok {
		n.handlers[name] = n.context.GetMsgHandler(name, n.I())
		handler = n.handlers[name]
	}
	return handler
}

func (n *network) getCBCHandler(name string) (*CBCHandler, bool) {
	handler := n.getOrCreateHandler(name)
	cbc, ok := handler.(*CBCHandler)
	return cbc, ok
}

func (n *network) sendInstanceBytes(name string, msgBytes []byte, to int) {
	msg := &Message{
		From:       n.I(),
		InstanceId: name,
		MsgBytes:   msgBytes,
	}
	go func() {
		n.writeCh <- newMessageTo(msg, to)
	}()
}

func (n *network) requestPayload(name string, to int) error {
	cbc, ok := n.getCBCHandler(name)
	if !ok {
		return errors.New("instance is not CBC")
	}
	if !cbc.authorizeFetchPeer(to) {
		return nil
	}
	msgBytes, err := cbc.BuildFetchRequest()
	if err != nil {
		return err
	}
	n.sendInstanceBytes(name, msgBytes, to)
	return nil
}

func (n *network) propose(view int, node HashNode) bool {
	if observer, ok := n.context.observer.(component.DirectPayloadObserver); ok {
		observer.BroadcastStarted(n.context.protocolLabel(), GetCBCName(view, n.I()), view, n.I(), n.I() == n.context.leaderForView(view), time.Now())
	}
	proposer := n.I()
	name := GetCBCName(view, proposer)
	n.cond.L.Lock()
	broadcastHandler, ok := n.handlers[name]
	if !ok {
		n.handlers[name] = n.context.GetMsgHandler(name, n.I())
		broadcastHandler, ok = n.handlers[name]
	}
	n.cond.L.Unlock()
	var msgBytes []byte
	var targets map[int][]byte
	var err error
	if cbc, ok := broadcastHandler.(*CBCHandler); ok && cbc.balanced != nil {
		targets, err = cbc.proposeBalancedTargets(node)
		if err != nil || len(targets) != n.N() {
			n.context.log.Printf("balanced proposal %s failed: %v", name, err)
			return false
		}
	} else {
		msgBytes, err = broadcastHandler.(BroadcastHandler).Propose(node)
		if err != nil || len(msgBytes) == 0 {
			return false
		}
	}
	msg := &Message{
		From:       n.I(),
		InstanceId: name,
		MsgBytes:   msgBytes,
	}
	for i := 0; i < n.N(); i++ {
		out := msg
		if targets != nil {
			target := *msg
			target.MsgBytes = targets[i]
			out = &target
		}
		go func() {
			n.writeCh <- newMessageTo(out, i)
		}()
	}
	return true
}

func (n *network) proposePartial(view int, node *Node, f int) {
	proposer := n.I()
	name := GetCBCName(view, proposer)
	n.cond.L.Lock()
	broadcastHandler, ok := n.handlers[name]
	if !ok {
		n.handlers[name] = n.context.GetMsgHandler(name, n.I())
		broadcastHandler, ok = n.handlers[name]
	}
	n.cond.L.Unlock()
	msgBytes, _ := broadcastHandler.(BroadcastHandler).Propose(node)
	msg := &Message{
		From:       n.I(),
		InstanceId: name,
		MsgBytes:   msgBytes,
	}
	for i := 0; i < (n.N() - f); i++ {
		go func() {
			n.writeCh <- newMessageTo(msg, i)
		}()
	}
}

func (n *network) timeout(view int) {
	name := GetTimeoutName(view)
	n.cond.L.Lock()
	toHandler, ok := n.handlers[name]
	if !ok {
		n.handlers[name] = n.context.GetMsgHandler(name, n.I())
		toHandler, ok = n.handlers[name]
	}
	n.cond.L.Unlock()
	msgBytes, err := toHandler.(interface{ Propose() ([]byte, error) }).Propose()
	if err != nil || len(msgBytes) == 0 {
		return
	}
	if n.context.tcMode && n.context.logLevel > 2 {
		n.context.log.Printf("[INFO] [Clownfish+TC] Timeout round=%d", view)
	}
	msg := &Message{
		From:       n.I(),
		InstanceId: name,
		MsgBytes:   msgBytes,
	}
	for i := 0; i < n.N(); i++ {
		go func() {
			n.writeCh <- newMessageTo(msg, i)
		}()
	}
}

func (n *network) novote(view int) bool {
	name := GetNovoteName(view)
	n.cond.L.Lock()
	handler, ok := n.handlers[name]
	if !ok {
		n.handlers[name] = n.context.GetMsgHandler(name, n.I())
		handler, ok = n.handlers[name]
	}
	n.cond.L.Unlock()
	msgBytes, err := handler.(*NOVOTEHandler).Propose()
	if err != nil || len(msgBytes) == 0 {
		return false
	}
	if n.context.tcMode {
		n.sendInstanceBytes(name, msgBytes, n.context.leaderForView(view+1))
		return true
	}
	msg := &Message{
		From:       n.I(),
		InstanceId: name,
		MsgBytes:   msgBytes,
	}
	for i := 0; i < n.N(); i++ {
		go func(to int) {
			n.writeCh <- newMessageTo(msg, to)
		}(i)
	}
	return true
}

func (n *network) Write(msg Message, to int) {
	msgBytes := serialize.Serialize(msg)
	n.network.Write(msgBytes, to)
}

func (n *network) Broadcast(msg Message) {
	msgBytes := serialize.Serialize(msg)
	n.network.Broadcast(msgBytes)
}

func (n *network) GetNode(idx string, to int) (*Node, error) {
	rCh := make(chan []byte, 1)
	err := n.network.WriteWithReply([]byte(idx), to, rCh)
	if err != nil {
		return nil, err
	}
	var node Node
	if err := serialize.Deserialize(<-rCh, &node); err != nil {
		return nil, err
	}
	return &node, nil
}

func (n *network) fastvote(view int, fv *FastVote) bool {
	return n.fastvoteIf(view, fv, nil)
}

func (n *network) fastvoteIf(view int, fv *FastVote, beforeDeadline func() bool) bool {
	name := GetFASTVOTEName(view, n.I())

	n.cond.L.Lock()

	handler, ok := n.handlers[name]
	if !ok {
		n.handlers[name] = n.context.GetMsgHandler(name, n.I())
		handler = n.handlers[name]
	}

	n.cond.L.Unlock()

	msgBytes, err := handler.(*FASTVOTEHandler).Propose(fv)
	if err != nil || len(msgBytes) == 0 || (beforeDeadline != nil && !beforeDeadline()) {
		return false
	}

	msg := &Message{
		From:       n.I(),
		InstanceId: name,
		MsgBytes:   msgBytes,
	}

	for i := 0; i < n.N(); i++ {
		go func() {
			n.writeCh <- newMessageTo(msg, i)
		}()
	}
	return true
}
