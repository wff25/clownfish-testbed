package tbls

import (
	ts "clownfish/src/utils/thresSign"
	"crypto/sha256"
	"errors"
	"sync"
)

const recoveryAuthCapacity = 512
const recoveryAuthMaxFlights = 64

type recoveryAuthKey struct{ committee, message, certificate [32]byte }
type recoveryAuthFlight struct {
	done chan struct{}
	err  error
}

type recoveryAuthCache struct {
	mu       sync.Mutex
	positive map[recoveryAuthKey]struct{}
	fifo     []recoveryAuthKey
	next     int
	flights  map[recoveryAuthKey]*recoveryAuthFlight
}

// VerifyRecovery caches successes by committee, message and certificate.
func (t *TBLS) VerifyRecovery(message []byte, certificate ts.Signature, public ts.PublicKey) error {
	return t.VerifyRecoveryAt(message, certificate, public, "unspecified", "")
}

func (t *TBLS) VerifyRecoveryAt(message []byte, certificate ts.Signature, public ts.PublicKey, context string, lockName string) error {
	if _, err := ts.RecoveryMessageDomain(message); err != nil {
		return err
	}
	return t.VerifyRecoveryScopedAt(message, certificate, public, context, lockName)
}

// VerifyRecoveryScopedAt includes the full signed context in the cache key.
func (t *TBLS) VerifyRecoveryScopedAt(message []byte, certificate ts.Signature, public ts.PublicKey, context string, lockName string) error {
	c := &t.recoveryAuth
	msg, cert := append([]byte(nil), message...), append([]byte(nil), certificate...)
	pk, ok := public.(*PublicKey)
	if !ok || pk == nil || pk.Key == nil || pk.Poly == nil || pk.N < 1 || pk.Poly.Threshold() < 1 || pk.Poly.Threshold() > pk.N {
		return errors.New("invalid recovery public key")
	}
	material, err := pk.MarshalBinary()
	if err != nil {
		return err
	}
	key := recoveryAuthKey{sha256.Sum256(material), sha256.Sum256(msg), sha256.Sum256(cert)}
	c.mu.Lock()
	if _, ok := c.positive[key]; ok {
		c.mu.Unlock()
		return nil
	}
	if flight := c.flights[key]; flight != nil {
		c.mu.Unlock()
		<-flight.done
		return flight.err
	}
	// Verify directly when all in-flight slots are busy.
	if len(c.flights) >= recoveryAuthMaxFlights {
		c.mu.Unlock()
		return t.verifyRecoverySignature(material, msg, cert)
	}
	if c.flights == nil {
		c.flights = make(map[recoveryAuthKey]*recoveryAuthFlight)
	}
	flight := &recoveryAuthFlight{done: make(chan struct{})}
	c.flights[key] = flight
	c.mu.Unlock()
	err = t.verifyRecoverySignature(material, msg, cert)
	c.mu.Lock()
	if err == nil {
		if c.positive == nil {
			c.positive = make(map[recoveryAuthKey]struct{})
		}
		if len(c.fifo) < recoveryAuthCapacity {
			c.fifo = append(c.fifo, key)
		} else {
			delete(c.positive, c.fifo[c.next])
			c.fifo[c.next] = key
			c.next = (c.next + 1) % recoveryAuthCapacity
		}
		c.positive[key] = struct{}{}
	}
	flight.err = err
	delete(c.flights, key)
	close(flight.done)
	c.mu.Unlock()
	return err
}

func (t *TBLS) verifyRecoverySignature(material, msg []byte, cert ts.Signature) error {
	pk, err := t.DecodePubKey(material)
	if err == nil && !pk.Key.Equal(pk.Poly.Commit()) {
		err = errors.New("recovery group key differs from polynomial")
	}
	if err != nil {
		return err
	}
	return t.Verify(msg, cert, pk)
}
