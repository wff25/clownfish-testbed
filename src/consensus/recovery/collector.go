// Package recovery verifies recovery quorums.
package recovery

import (
	ts "clownfish/src/utils/thresSign"
	"clownfish/src/utils/thresSign/tbls"
	"errors"
	"fmt"
	"strconv"
	"sync"
)

type Collector struct {
	domain          string
	mu              sync.Mutex
	ctx             *ts.ThresSignContext
	crypto          ts.RecoveryCrypto
	initErr         error
	n, f            int
	message         []byte
	signingMessage  []byte
	entries         []ts.SignShare
	seen            map[int]bool
	forwarded, done bool
}

func New(ctx *ts.ThresSignContext, n, f int, instance, domain string) *Collector {
	c := &Collector{domain: domain, ctx: ctx, n: n, f: f, message: []byte(instance), seen: map[int]bool{}}
	if n < 1 || f < 0 || f > (n-1)/3 {
		c.initErr = errors.New("invalid recovery committee")
		return c
	}
	if domain != "timeout" && domain != "novote" {
		c.initErr = errors.New("unknown recovery certificate domain")
		return c
	}
	prefix := domain + "-"
	if len(instance) <= len(prefix) || instance[:len(prefix)] != prefix {
		c.initErr = errors.New("invalid recovery domain")
		return c
	}
	round, err := strconv.Atoi(instance[len(prefix):])
	if err != nil || round < 0 || instance != prefix+strconv.Itoa(round) {
		c.initErr = errors.New("invalid recovery round")
		return c
	}
	if ctx == nil {
		c.initErr = errors.New("missing recovery key context")
		return c
	}
	c.signingMessage, c.initErr = ctx.RecoveryAuthBytes(c.message)
	if c.initErr != nil {
		return c
	}
	c.crypto = ctx.Recovery
	if domains, ok := c.crypto.(ts.RecoveryCryptoDomains); ok {
		c.crypto, c.initErr = domains.ForDomain(domain)
		if c.initErr != nil {
			return c
		}
	}
	if c.crypto == nil {
		method, ok := ctx.Method.(*tbls.TBLS)
		key, kok := ctx.PubKey.(*tbls.PublicKey)
		if !ok || !kok {
			if _, valid := ctx.Method.(signerValidator); !valid {
				c.initErr = errors.New("recovery method lacks signer binding")
			} else {
				c.crypto = &nativeEager{ctx: ctx}
			}
			return c
		}
		c.crypto, c.initErr = tbls.NewRecoveryCrypto(method, key)
	}
	return c
}

type signerValidator interface {
	ValidateCBCSigner(ts.PublicKey, int, int, []byte) error
}

// nativeEager verifies each share before admission.
type nativeEager struct{ ctx *ts.ThresSignContext }

func (e *nativeEager) ValidateSigner(from int, sig []byte, n, f int) error {
	if n < 1 || f < 0 || f > (n-1)/3 {
		return errors.New("invalid recovery committee")
	}
	return e.ctx.Method.(signerValidator).ValidateCBCSigner(e.ctx.PubKey, from, n, sig)
}

func (e *nativeEager) VerifyShare(msg, sig []byte) error { return e.ctx.VerifyShare(msg, sig) }

func (c *Collector) ClaimForward() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.forwarded || c.done || c.initErr != nil {
		return false
	}
	c.forwarded = true
	return true
}

func (c *Collector) Stop() { c.mu.Lock(); c.done = true; c.mu.Unlock() }

// Add admits a share and returns a verified certificate at quorum.
func (c *Collector) Add(from int, sig []byte, amplify bool) (forward bool, cert ts.Signature, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.initErr != nil {
		return false, nil, c.initErr
	}
	if c.done {
		return false, nil, nil
	}
	frozen := append([]byte(nil), sig...)
	e := c.crypto.ValidateSigner(from, frozen, c.n, c.f)
	if e != nil {
		return false, nil, e
	}
	if c.seen[from] {
		return false, nil, nil
	}
	e = c.crypto.VerifyShare(c.signingMessage, frozen)
	if e != nil {
		return false, nil, e
	}
	c.seen[from] = true
	c.entries = append(c.entries, frozen)
	if amplify && !c.forwarded && len(c.entries) >= c.f+1 {
		c.forwarded = true
		forward = true
	}

	if len(c.entries) < c.n-c.f {
		return forward, nil, nil
	}
	shares := make([]ts.SignShare, len(c.entries))
	for i, v := range c.entries {
		shares[i] = v
	}
	cert, e = c.ctx.CombineRecovery(c.message, shares)
	if e == nil {
		e = c.ctx.VerifyRecoveryAt(c.message, cert, "local_formation", "recovery.Collector.mu")
	}
	if e != nil {
		return forward, nil, fmt.Errorf("recovery quorum verification: %w", e)
	}
	if cert == nil {
		return forward, nil, nil
	}
	c.done = true
	return forward, cert, nil
}
