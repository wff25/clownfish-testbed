package node

// Stop a late fetcher if shutdown won the race.
func (n *Node) installConsensusFetchStop(stop func()) bool {
	n.statusLock.Lock()
	if n.consensusStopped {
		n.statusLock.Unlock()
		stop()
		return false
	}
	n.consensusFetchStop = stop
	n.statusLock.Unlock()
	return true
}

func (n *Node) stopConsensusFetching() {
	n.statusLock.Lock()
	n.consensusStopped = true
	stop := n.consensusFetchStop
	n.consensusFetchStop = nil
	n.statusLock.Unlock()
	if stop != nil {
		stop()
	}
}
