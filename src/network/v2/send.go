package network

import (
	"context"
	"fmt"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	"clownfish/src/network/v2/rpc"
)

type SendDoneFunc func(error, time.Duration)

func (s *Server) TryDail(to string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		err := s.Dail(to)
		if err == nil {
			if s.logLevel > 2 {
				s.log.Printf("[INFO] Successfully dialed %s", to)
			}
			return nil
		}
		if s.logLevel > 1 {
			s.log.Printf("[WARN] Failed to dial %s: %v", to, err)
		}
		time.Sleep(3 * time.Second)
	}
	return fmt.Errorf("failed to dial %s within %s", to, timeout)
}

func (s *Server) Dail(to string) error {
	s.lock.Lock()
	defer s.lock.Unlock()
	if _, exists := s.clients[to]; exists {
		return nil
	}
	client, err := grpc.NewClient(to,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDefaultCallOptions(
			grpc.MaxCallRecvMsgSize(64<<20),
			grpc.MaxCallSendMsgSize(64<<20),
		),
		grpc.WithInitialWindowSize(32<<20),
		grpc.WithInitialConnWindowSize(64<<20),
	)
	if err != nil {
		return err
	}
	s.clients[to] = client
	return nil
}

func (s *Server) Send(to string, type_ int, msg []byte, replyCh chan []byte) error {
	return s.SendTracked(to, type_, msg, replyCh, nil)
}

// SendTracked calls onDone once when the RPC finishes.
func (s *Server) SendTracked(to string, type_ int, msg []byte, replyCh chan []byte, onDone SendDoneFunc) error {
	start := time.Now()
	if !s.AllowApplicationTo(s.GetIDfromAddress(to), type_, msg) {
		if replyCh != nil {
			select {
			case replyCh <- nil:
			default:
			}
		}
		if onDone != nil {
			onDone(ErrApplicationBlocked, time.Since(start))
		}
		return ErrApplicationBlocked
	}
	if err := s.Dail(to); err != nil {
		if onDone != nil {
			onDone(err, time.Since(start))
		}
		return err
	}
	s.lock.Lock()
	client := rpc.NewServiceClient(s.clients[to])
	s.lock.Unlock()

	go func() {
		retryTimes := s.config.Retry
	retry:
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		reply, err := client.Serve(ctx, &rpc.Msg{
			From:      s.name,
			Type:      int64(type_),
			Payload:   msg,
			NeedReply: replyCh != nil,
		})
		if err != nil {
			if retryTimes > 0 {
				time.Sleep(500 * time.Millisecond)
				retryTimes--
				if s.logLevel > 1 {
					s.log.Printf("[WARN] Retry to send message to %s: %v", to, err)
				}
				goto retry
			}
			if s.logLevel > 1 {
				s.log.Printf("[WARN] Failed to send message to %s: %v", to, err)
			}
			if replyCh != nil {
				replyCh <- nil
			}
			if onDone != nil {
				onDone(err, time.Since(start))
			}
			return
		}

		s.dcLock.Lock()
		s.dataCollect.TrafficClientSent += len(msg)
		if replyCh != nil {
			s.dataCollect.TrafficClientReceived += len(reply.Payload)
		}
		s.dcLock.Unlock()

		if replyCh != nil {
			replyCh <- reply.Payload
		}
		if onDone != nil {
			onDone(nil, time.Since(start))
		}
	}()

	return nil
}

func (s *Server) SendSync(to string, type_ int, msg []byte, replyCh chan []byte) error {
	return s.SendSyncContext(context.Background(), to, type_, msg, replyCh)
}

// SendSyncContext uses the caller's deadline or 10 seconds per attempt.
func (s *Server) SendSyncContext(ctx context.Context, to string, type_ int, msg []byte, replyCh chan []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !s.AllowApplicationTo(s.GetIDfromAddress(to), type_, msg) {
		if replyCh != nil {
			select {
			case replyCh <- nil:
			default:
			}
		}
		return ErrApplicationBlocked
	}
	if err := s.Dail(to); err != nil {
		return err
	}
	s.lock.Lock()
	client := rpc.NewServiceClient(s.clients[to])
	s.lock.Unlock()

	retryTimes := s.config.Retry
retry:
	callCtx := ctx
	cancel := func() {}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		callCtx, cancel = context.WithTimeout(ctx, 10*time.Second)
	}
	reply, err := client.Serve(callCtx, &rpc.Msg{
		From:      s.name,
		Type:      int64(type_),
		Payload:   msg,
		NeedReply: replyCh != nil,
	})
	cancel()
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if retryTimes > 0 {
			timer := time.NewTimer(500 * time.Millisecond)
			select {
			case <-timer.C:
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			}
			retryTimes--
			if s.logLevel > 1 {
				s.log.Printf("[WARN] Sync: Retry to send message to %s: %v", to, err)
			}
			goto retry
		}
		if s.logLevel > 1 {
			s.log.Printf("[WARN] Sync: Failed to send message to %s: %v", to, err)
		}
		if replyCh != nil {
			select {
			case replyCh <- nil:
			case <-ctx.Done():
			}
		}
		return err
	}

	s.dcLock.Lock()
	s.dataCollect.TrafficClientSent += len(msg)
	if replyCh != nil {
		s.dataCollect.TrafficClientReceived += len(reply.Payload)
	}
	s.dcLock.Unlock()

	if replyCh != nil {
		select {
		case replyCh <- reply.Payload:
		case <-ctx.Done():
			return ctx.Err()
		}
	}

	return nil
}

func SendDirect(to string, type_ int, msg []byte, replyCh chan []byte) error {
	conn, err := grpc.NewClient(to,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithInitialWindowSize(32*1024*1024),
		grpc.WithInitialConnWindowSize(32*1024*1024),
	)
	if err != nil {
		return err
	}
	client := rpc.NewServiceClient(conn)

	go func() {
		reply, err := client.Serve(context.Background(), &rpc.Msg{
			From:      "direct",
			Type:      int64(type_),
			Payload:   msg,
			NeedReply: replyCh != nil,
		})
		if err != nil {
			if replyCh != nil {
				replyCh <- nil
			}
			return
		}

		if replyCh != nil {
			replyCh <- reply.Payload
		}
	}()

	return nil
}
