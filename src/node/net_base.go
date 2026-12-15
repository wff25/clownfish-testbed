package node

import (
	"context"
	"log"

	"clownfish/src/byzantine"
	"clownfish/src/network/v2"
)

type networkMessage struct {
	msg  []byte
	from int
}

type NetworkBase struct {
	server     *network.Server
	n          int
	i          int
	censorship byzantine.Config

	msgCh chan *networkMessage

	msgReplyCh chan *struct {
		msg     []byte
		from    int
		replyCh chan []byte
	}

	log *log.Logger
}

func NewNetworkBase(server *network.Server, n int, i int, logger *log.Logger) *NetworkBase {
	return &NetworkBase{
		server: server,
		n:      n,
		i:      i,

		msgCh: make(chan *networkMessage, 100000),

		msgReplyCh: make(chan *struct {
			msg     []byte
			from    int
			replyCh chan []byte
		}, 100000),

		log: logger,
	}
}

func (nb *NetworkBase) N() int {
	return nb.n
}

func (nb *NetworkBase) I() int {
	return nb.i
}

func (nb *NetworkBase) CensorshipConfig() byzantine.Config { return nb.censorship.Clone() }

func (nb *NetworkBase) WriteContext(ctx context.Context, msg []byte, to int) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if to == nb.i {
		nb.addMessage(msg, nb.i)
		return nil
	}
	return nb.server.SendSyncContext(ctx, nb.server.GetAddressFromList(to), P2P_WRITE, msg, nil)
}

func (nb *NetworkBase) Write(msg []byte, to int) error {
	if to == nb.i {
		nb.addMessage(msg, nb.i)
		return nil
	}
	return nb.server.Send(nb.server.GetAddressFromList(to), P2P_WRITE, msg, nil)
}

func (nb *NetworkBase) Read() ([]byte, int, error) {
	req := <-nb.msgCh
	return req.msg, req.from, nil
}

func (nb *NetworkBase) WriteWithReply(msg []byte, to int, replyCh chan []byte) error {
	if to == nb.i {
		nb.addReplyMessage(msg, to, replyCh)
		return nil
	}
	return nb.server.Send(nb.server.GetAddressFromList(to), P2P_WRITE_WITH_REPLY, msg, replyCh)
}

func (nb *NetworkBase) ReadAndReply() ([]byte, int, chan []byte, error) {
	req := <-nb.msgReplyCh
	return req.msg, req.from, req.replyCh, nil
}

func (nb *NetworkBase) addMessage(msg []byte, from int) {
	go func() {
		nb.msgCh <- &networkMessage{msg: msg, from: from}
	}()
}

func (nb *NetworkBase) addReplyMessage(msg []byte, from int, replyCh chan []byte) {
	go func() {
		nb.msgReplyCh <- &struct {
			msg     []byte
			from    int
			replyCh chan []byte
		}{msg, from, replyCh}
	}()
}
