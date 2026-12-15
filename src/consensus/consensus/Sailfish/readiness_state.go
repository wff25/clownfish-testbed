package dag

import "time"

type sfTimer interface{ Stop() bool }
type sfTimerEvent struct {
	round      int
	generation uint64
	firedAt    time.Time
}

func (dag *Sailfish) clockNow() time.Time {
	if dag.now != nil {
		return dag.now()
	}
	return time.Now()
}

// Start the deadline under stateLock before signing and fanout.
func (dag *Sailfish) activateRoundLocked(round int) {
	if round <= dag.activeRound {
		return
	}
	if dag.activeTimer != nil {
		dag.activeTimer.Stop()
	}
	duration := dag.roundTimeout(round)
	dag.activeRound = round
	dag.timerGeneration++
	dag.timerExpired = false
	dag.timerArmedAt = dag.clockNow()
	dag.timerDeadline = dag.timerArmedAt.Add(duration)
	event := sfTimerEvent{round: round, generation: dag.timerGeneration}
	arm := dag.makeTimer
	if arm == nil {
		arm = func(d time.Duration, cb func()) sfTimer { return time.AfterFunc(d, cb) }
	}
	remaining := dag.timerDeadline.Sub(dag.clockNow())
	if remaining < 0 {
		remaining = 0
	}
	dag.activeTimer = arm(remaining, func() { event.firedAt = dag.clockNow(); dag.timerEvents <- event })
}

func (dag *Sailfish) handleTimerEvent(event sfTimerEvent) {
	dag.stateLock.Lock()
	defer dag.stateLock.Unlock()
	if event.round != dag.activeRound || event.generation != dag.timerGeneration || dag.timerExpired {
		return
	}
	// Check the original deadline on delayed timer events.
	if dag.clockNow().Before(dag.timerDeadline) {
		return
	}
	dag.timerExpired = true
	// Suppress duplicate recovery actions for the same round.
	if dag.state.view == event.round && dag.state.sf_state >= SF_TIMEOUT {
		return
	}
	dag.network.timeout(event.round)
	if dag.state.view == event.round && dag.state.sf_state < SF_TIMEOUTSENT {
		dag.state = NewSailfishState(event.round, SF_TIMEOUTSENT)
	}
}
