package network

import "time"

type DataCollect struct {
	StartTime             time.Time
	TrafficServerReceived int
	TrafficServerSent     int

	TrafficClientSent     int
	TrafficClientReceived int
}

func (s *Server) GetDataCollect() DataCollect {
	s.dcLock.Lock()
	defer s.dcLock.Unlock()
	return s.dataCollect
}
