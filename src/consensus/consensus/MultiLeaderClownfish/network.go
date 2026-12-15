package dag

import (
	"errors"
	"runtime"
	"sync"
	"time"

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

func (n *network) cbcActor(name string, queue <-chan cbcQueuedMessage) {
	for queued := range queue {
		msg := queued.msg

		n.cbcWorkerGate <- struct{}{}

		handler := n.getOrCreateHandler(name)
		var sendBytess []*SendTuple
		var err error
		if h, ok := handler.(*CBCHandler); ok && n.context.balancedBroadcast {
			sendBytess, err = h.HandleMessageFrom(msg.MsgBytes, msg.From, msg.InstanceId)
		} else {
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
	msgBytes, err := cbc.BuildFetchRequest()
	if err != nil {
		return err
	}
	if cbc.balanced != nil && !cbc.authorizeBalancedFetch(to) {
		return nil
	}
	n.sendInstanceBytes(name, msgBytes, to)
	return nil
}

func (n *network) propose(view int, node HashNode) bool {
	proposer := n.I()
	name := GetCBCName(view, proposer)
	handler := n.getOrCreateHandler(name).(*CBCHandler)
	var ordinary []byte
	var coded map[int][]byte
	var err error
	if handler.balanced != nil {
		coded, err = handler.proposeBalancedTargets(node)
	} else {
		ordinary, err = handler.Propose(node)
	}
	if err != nil {
		n.context.log.Printf("CBC proposal %s failed: %v", name, err)
		return false
	}
	msg := newMessage(proposer, name, ordinary)
	for to := 0; to < n.N(); to++ {
		outgoing := msg
		if coded != nil {
			outgoing = newMessage(proposer, name, coded[to])
		}
		go func() {
			n.writeCh <- newMessageTo(outgoing, to)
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

func (n *network) novote(view int) {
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
	for i := 0; i < n.N(); i++ {
		go func(to int) {
			n.writeCh <- newMessageTo(msg, to)
		}(i)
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

func (n *network) fastvote(view int, fv *FastVote, deadline time.Time) {
	name := GetFASTVOTEName(view, n.I())

	n.cond.L.Lock()

	handler, ok := n.handlers[name]
	if !ok {
		n.handlers[name] = n.context.GetMsgHandler(name, n.I())
		handler = n.handlers[name]
	}

	n.cond.L.Unlock()

	msgBytes, err := handler.(*FASTVOTEHandler).Propose(fv)
	if err != nil || !time.Now().Before(deadline) {
		return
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
