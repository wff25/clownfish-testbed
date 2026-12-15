package timeoutcond

import (
	"sync"
	"sync/atomic"
	"time"
	"unsafe"
)

// Cond supports broadcast and timed waits.
type Cond struct {
	L sync.Locker
	n unsafe.Pointer
}

func NewCond(l sync.Locker) *Cond {
	c := &Cond{L: l}
	n := make(chan struct{})
	c.n = unsafe.Pointer(&n)
	return c
}

// Wait releases the lock and reacquires it before returning.
func (c *Cond) Wait() {
	n := c.NotifyChan()
	c.L.Unlock()
	<-n
	c.L.Lock()
}

// Wait with a timeout.
func (c *Cond) WaitWithTimeout(t time.Duration) bool {
	r := false
	n := c.NotifyChan()
	c.L.Unlock()
	select {
	case <-n:
		r = true
	case <-time.After(t):
	}
	c.L.Lock()
	return r
}

// Wait with a timeout.
func (c *Cond) WaitWithTimeoutCh(ch <-chan time.Time) bool {
	r := false
	n := c.NotifyChan()
	c.L.Unlock()
	select {
	case <-n:
		r = true
	case <-ch:
	}
	c.L.Lock()
	return r
}

// Returns a channel that can be used to wait for next Broadcast() call.
func (c *Cond) NotifyChan() <-chan struct{} {
	ptr := atomic.LoadPointer(&c.n)
	return *((*chan struct{})(ptr))
}

// Broadcast wakes all waiters.
func (c *Cond) Broadcast() {
	n := make(chan struct{})
	ptrOld := atomic.SwapPointer(&c.n, unsafe.Pointer(&n))
	close(*(*chan struct{})(ptrOld))
}
