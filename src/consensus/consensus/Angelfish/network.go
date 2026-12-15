package dag

import (
	"errors"
	"runtime"
	"sync"

	"clownfish/src/consensus/component"
	"clownfish/src/utils/serialize"
	timeoutcond "clownfish/src/utils/timeoutCond"
)

type network struct {
	network *component.Network
	context DAGBase

	cond     *timeoutcond.Cond
	handlers map[string]MsgHandler
	writeCh  chan *MessageTo

	cbcQueues     map[string]chan cbcQueuedMessage
	cbcWorkerGate chan struct{}
	supportQueues map[string]chan Message
}

type cbcQueuedMessage struct {
	msg Message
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
	return &network{
		network:       base,
		context:       context,
		cond:          timeoutcond.NewCond(&sync.Mutex{}),
		handlers:      make(map[string]MsgHandler),
		writeCh:       make(chan *MessageTo),
		cbcQueues:     make(map[string]chan cbcQueuedMessage),
		cbcWorkerGate: make(chan struct{}, parallelism),
		supportQueues: make(map[string]chan Message),
	}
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
		broadcastHandler := n.getOrCreateHandler(name)
		if isCBCMessageHandler(broadcastHandler) {
			n.enqueueCBCMessage(name, msg)
			continue
		}
		if _, ok := broadcastHandler.(*SupportHandler); ok {
			n.enqueueSupportMessage(name, msg)
			continue
		}
		sendBytess, err := broadcastHandler.HandleMessage(msg.MsgBytes)
		n.dispatchSendTuples(msg.InstanceId, sendBytess, err)
	}
}

func (n *network) enqueueCBCMessage(name string, msg Message) {
	queued := cbcQueuedMessage{msg: msg}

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

func (n *network) enqueueSupportMessage(name string, msg Message) {
	n.cond.L.Lock()
	queue, ok := n.supportQueues[name]
	if !ok {
		queue = make(chan Message, 1024)
		n.supportQueues[name] = queue
		go n.supportActor(name, queue)
	}
	n.cond.L.Unlock()
	queue <- msg
}

func (n *network) supportActor(name string, queue <-chan Message) {
	for msg := range queue {
		handler := n.getOrCreateHandler(name)
		sendBytess, err := handler.HandleMessage(msg.MsgBytes)
		n.dispatchSendTuples(msg.InstanceId, sendBytess, err)
	}
}

func (n *network) cbcActor(name string, queue <-chan cbcQueuedMessage) {
	for queued := range queue {
		msg := queued.msg

		n.cbcWorkerGate <- struct{}{}

		handler := n.getOrCreateHandler(name)
		sendBytess, err := handler.HandleMessage(msg.MsgBytes)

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
	msgBytes, err := cbc.BuildFetchRequest()
	if err != nil {
		return err
	}
	n.sendInstanceBytes(name, msgBytes, to)
	return nil
}

func (n *network) propose(view int, node HashNode) {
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
	for i := 0; i < n.N(); i++ {
		to := i
		go func() {
			messageTo := newMessageTo(msg, to)
			n.writeCh <- messageTo
		}()
	}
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
	msgBytes, _ := toHandler.(*TMOHandler).Propose()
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

func (n *network) novote(view int, leader int) {
	name := GetNovoteName(view)
	n.cond.L.Lock()
	handler, ok := n.handlers[name]
	if !ok {
		n.handlers[name] = n.context.GetMsgHandler(name, n.I())
		handler, ok = n.handlers[name]
	}
	n.cond.L.Unlock()
	msgBytes, _ := handler.(*NOVOTEHandler).Propose()
	msg := &Message{
		From:       n.I(),
		InstanceId: name,
		MsgBytes:   msgBytes,
	}
	go func() {
		n.writeCh <- newMessageTo(msg, leader)
	}()
}

func (n *network) support(view int, vote bool, proposeNextRound bool) {
	name := GetSupportName(view)
	n.cond.L.Lock()
	handler, ok := n.handlers[name]
	if !ok {
		n.handlers[name] = n.context.GetMsgHandler(name, n.I())
		handler, ok = n.handlers[name]
	}
	n.cond.L.Unlock()
	msgBytes, _ := handler.(*SupportHandler).Propose(vote, proposeNextRound)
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

func (n *network) broadcastSupportCertificate(view int, msgBytes []byte) {
	name := GetSupportName(view)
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
