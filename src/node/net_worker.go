package node

import (
	"context"
	"fmt"

	"clownfish/src/network/v2"
)

func (n *Node) handleWorkerMessage(msg *network.Message) {
	if n.crashed {
		return
	}
	if n.workerServer == nil || n.workerNetwork == nil || n.networkBase == nil {
		n.dropMessage(msg)
		return
	}
	from := n.workerServer.GetIDfromName(msg.From)
	if from < 0 || from >= n.networkBase.N() {
		if n.config.LogLevel > 0 {
			n.log.Println("[ERROR] Invalid sender ID in P2P_WRITE_TO_WORKER message:", from)
		}
		return
	}
	n.workerNetwork.addMessage(msg)
}

type workerNetwork struct {
	server *network.Server
	n, i   int

	ch chan *network.Message
}

func NewWorkerNetwork(server *network.Server, i, n int) *workerNetwork {
	return &workerNetwork{
		server: server,
		n:      n,
		i:      i,
		ch:     make(chan *network.Message, 100),
	}
}

func (wn *workerNetwork) Broadcast(ctx context.Context, data []byte) error {
	errorCh := make(chan error, wn.n-1)
	launched := 0
	for i := range wn.n {
		if i != wn.i {
			launched++
			go func(i int) {
				err := wn.server.SendSyncContext(ctx, wn.server.GetAddressFromList(i), 0, data, nil)
				errorCh <- err
			}(i)
		}
	}
	for range launched {
		select {
		case err := <-errorCh:
			if err != nil {
				return err
			}
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

func (wn *workerNetwork) BroadcastWithReply(context context.Context, data []byte) ([][]byte, error) {
	return wn.BroadcastWithReplyQuorum(context, data, -1, nil)
}

func (wn *workerNetwork) BroadcastWithReplyQuorum(ctx context.Context, data []byte, quorum int, accept func([]byte) bool) ([][]byte, error) {
	if quorum == 0 {
		return nil, nil
	}
	type result struct {
		reply []byte
		err   error
	}
	peerCount := max(wn.n-1, 0)
	resultCh := make(chan result, peerCount)
	childCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	launched := 0
	for i := range wn.n {
		if i == wn.i {
			continue
		}
		launched++
		go func(i int) {
			replyCh := make(chan []byte, 1)
			err := wn.server.SendSyncContext(childCtx, wn.server.GetAddressFromList(i), 0, data, replyCh)
			if err != nil {
				resultCh <- result{err: err}
				return
			}
			select {
			case reply := <-replyCh:
				resultCh <- result{reply: reply}
			case <-childCtx.Done():
				resultCh <- result{err: childCtx.Err()}
			}
		}(i)
	}
	if quorum < 0 {
		quorum = launched
	}
	if quorum == 0 {
		return nil, nil
	}
	if quorum > launched {
		return nil, fmt.Errorf("worker quorum unreachable: %d recipients for %d replies", launched, quorum)
	}
	replies := make([][]byte, 0, quorum)
	accepted := 0
	var firstErr error
	for range launched {
		select {
		case res := <-resultCh:
			if res.err != nil {
				if firstErr == nil && res.err != context.Canceled {
					firstErr = res.err
				}
				continue
			}
			if accept != nil && !accept(res.reply) {
				continue
			}
			replies = append(replies, res.reply)
			accepted++
			if accepted >= quorum {
				cancel()
				return replies, nil
			}
		case <-ctx.Done():
			return replies, ctx.Err()
		}
	}
	if firstErr != nil {
		return replies, firstErr
	}
	return replies, fmt.Errorf("worker quorum replies not reached: got %d want %d", accepted, quorum)
}

func (wn *workerNetwork) Request(ctx context.Context, to int, data []byte) ([]byte, error) {
	replyCh := make(chan []byte, 1)
	if err := wn.server.SendSyncContext(ctx, wn.server.GetAddressFromList(to), 0, data, replyCh); err != nil {
		return nil, err
	}
	select {
	case reply := <-replyCh:
		return reply, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (wn *workerNetwork) Receive(context context.Context) ([]byte, chan []byte, error) {
	select {
	case msg := <-wn.ch:
		return msg.Payload, msg.ReplyCh, nil
	case <-context.Done():
		return nil, nil, nil
	}
}

func (wn *workerNetwork) addMessage(msg *network.Message) {
	go func() {
		wn.ch <- msg
	}()
}
