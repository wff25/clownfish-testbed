package network

import "strconv"

func (s *Server) GetAddressFromList(id int) string {
	if id < 0 || id >= len(s.config.AddressList) {
		return ""
	}
	return s.config.AddressList[id]
}

func (s *Server) GetIDfromAddress(address string) int {
	for i, addr := range s.config.AddressList {
		if addr == address {
			return i
		}
	}
	return -1
}

func (s *Server) GetIDfromName(name string) int {
	id, err := strconv.Atoi(name)
	if err == nil {
		return id
	}
	return -1
}

func (s *Server) GetConfig() NetworkConfig {
	return s.config
}
