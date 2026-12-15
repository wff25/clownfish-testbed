package network

import "errors"

// ApplicationPolicy uses transport endpoints, reversed for replies.
type ApplicationPolicy func(from, to, messageType int, payload []byte, reply bool) bool

var ErrApplicationBlocked = errors.New("application message blocked by policy")

func (s *Server) SetApplicationPolicy(policy ApplicationPolicy) {
	s.lock.Lock()
	s.applicationPolicy = policy
	s.lock.Unlock()
}

func (s *Server) allowApplication(to, messageType int, payload []byte, reply bool) bool {
	s.lock.Lock()
	policy := s.applicationPolicy
	s.lock.Unlock()
	return policy == nil || policy(s.GetIDfromName(s.name), to, messageType, payload, reply)
}

// AllowApplicationTo lets a broadcast count the recipients it actually starts.
func (s *Server) AllowApplicationTo(to, messageType int, payload []byte) bool {
	return s.allowApplication(to, messageType, payload, false)
}
