package network

import (
	"context"
	"errors"

	"clownfish/src/network/v2/rpc"
)

type Message struct {
	From    string
	Type    int
	Payload []byte

	ReplyCh chan []byte
}

func newMessage(msg *rpc.Msg) *Message {
	if msg.NeedReply {
		return &Message{
			From:    msg.From,
			Type:    int(msg.Type),
			Payload: msg.Payload,
			ReplyCh: make(chan []byte, 1),
		}
	}
	return &Message{
		From:    msg.From,
		Type:    int(msg.Type),
		Payload: msg.Payload,
		ReplyCh: nil,
	}
}

type grpcServer struct {
	rpc.UnimplementedServiceServer
	server *Server
}

func newGrpcServer(s *Server) *grpcServer {
	return &grpcServer{
		server: s,
	}
}

func (grpcS *grpcServer) Serve(ctx context.Context, msg *rpc.Msg) (*rpc.Reply, error) {
	s := grpcS.server

	s.dcLock.Lock()
	s.dataCollect.TrafficServerReceived += len(msg.Payload)
	s.dcLock.Unlock()

	Msg := newMessage(msg)
	select {
	case s.msgCh <- Msg:

	case <-ctx.Done():
		return &rpc.Reply{}, errors.New("server context done")
	}

	if msg.NeedReply {
		select {
		case reply := <-Msg.ReplyCh:
			if !s.allowApplication(s.GetIDfromName(msg.From), int(msg.Type), reply, true) {
				return &rpc.Reply{}, ErrApplicationBlocked
			}
			s.dcLock.Lock()
			s.dataCollect.TrafficServerSent += len(reply)
			s.dcLock.Unlock()

			return &rpc.Reply{Payload: reply}, nil

		case <-ctx.Done():
			return &rpc.Reply{}, errors.New("server context done")
		}
	}

	return &rpc.Reply{}, nil
}
