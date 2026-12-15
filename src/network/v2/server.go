package network

import (
	"context"
	"log"
	"net"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/reflection"

	"clownfish/src/network/v2/rpc"
)

type Server struct {
	context context.Context
	cancel  context.CancelFunc
	config  NetworkConfig

	name  string
	port  string
	msgCh chan *Message

	lock              sync.Mutex
	clients           map[string]*grpc.ClientConn
	lastAlive         map[string]time.Time
	applicationPolicy ApplicationPolicy

	dcLock      sync.Mutex
	dataCollect DataCollect

	logLevel int
	log      *log.Logger
}

func NewServer(config NetworkConfig, name string, port string, msgCh chan *Message, logLevel int, logger *log.Logger) *Server {
	s := &Server{
		config: config,

		name:  name,
		port:  port,
		msgCh: msgCh,

		lock:      sync.Mutex{},
		clients:   make(map[string]*grpc.ClientConn),
		lastAlive: make(map[string]time.Time),

		dcLock:      sync.Mutex{},
		dataCollect: DataCollect{},

		logLevel: logLevel,
		log:      logger,
	}
	return s
}

func (s *Server) Start() error {
	s.dataCollect.StartTime = time.Now()
	s.context, s.cancel = context.WithCancel(context.Background())

	grpcServer := grpc.NewServer(
		grpc.MaxRecvMsgSize(64<<20),
		grpc.MaxSendMsgSize(64<<20),
		grpc.InitialWindowSize(32<<20),
		grpc.InitialConnWindowSize(64<<20),
		grpc.MaxConcurrentStreams(100000),
	)
	rpc.RegisterServiceServer(grpcServer, newGrpcServer(s))

	reflection.Register(grpcServer)

	listener, err := net.Listen("tcp", net.JoinHostPort("", s.port))
	if err != nil {
		return err
	}
	go grpcServer.Serve(listener)

	go func() {
		<-s.context.Done()
		grpcServer.Stop()
	}()
	return nil
}

func (s *Server) Stop() bool {
	if s.context.Err() != nil {
		return false
	}
	s.cancel()
	return true
}
