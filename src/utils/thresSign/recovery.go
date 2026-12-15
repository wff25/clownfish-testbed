package thressign

import (
	"errors"
	"strconv"
	"strings"
)

// RecoveryMessageDomain checks the canonical certificate type and round.
func RecoveryMessageDomain(message []byte) (string, error) {
	domain, number, ok := strings.Cut(string(message), "-")
	if !ok || (domain != "timeout" && domain != "novote") {
		return "", errors.New("invalid recovery domain")
	}
	round, err := strconv.Atoi(number)
	if err != nil || round < 0 || strconv.Itoa(round) != number {
		return "", errors.New("invalid recovery round")
	}
	return domain, nil
}

func (ctx *ThresSignContext) RecoveryAuthBytes(message []byte) ([]byte, error) {
	domain, err := RecoveryMessageDomain(message)
	if err != nil {
		return nil, err
	}
	purpose := PurposeNoVote
	if domain == "timeout" {
		purpose = PurposeTimeout
	}
	return ctx.AuthBytes(purpose, message)
}

func (ctx *ThresSignContext) SignRecovery(message []byte) (SignShare, error) {
	input, err := ctx.RecoveryAuthBytes(message)
	if err != nil {
		return nil, err
	}
	return ctx.Sign(input)
}

func (ctx *ThresSignContext) VerifyRecoveryShare(message []byte, signature SignShare) error {
	input, err := ctx.RecoveryAuthBytes(message)
	if err != nil {
		return err
	}
	return ctx.VerifyShare(input, signature)
}

func (ctx *ThresSignContext) CombineRecovery(message []byte, signatures []SignShare) (Signature, error) {
	input, err := ctx.RecoveryAuthBytes(message)
	if err != nil {
		return nil, err
	}
	return ctx.Combine(input, signatures)
}

// VerifyRecovery reuses successful checks only within the same key context.
func (ctx *ThresSignContext) VerifyRecovery(message []byte, certificate Signature) error {
	return ctx.VerifyRecoveryAt(message, certificate, "unspecified", "")
}

func (ctx *ThresSignContext) VerifyRecoveryAt(message []byte, certificate Signature, context string, lockName string) error {
	input, err := ctx.RecoveryAuthBytes(message)
	if err != nil {
		return err
	}
	if ctx == nil || ctx.Method == nil || ctx.PubKey == nil {
		return errors.New("missing recovery key context")
	}
	if verifier, ok := ctx.Method.(interface {
		VerifyRecoveryScopedAt([]byte, Signature, PublicKey, string, string) error
	}); ok {
		return verifier.VerifyRecoveryScopedAt(input, certificate, ctx.PubKey, context, lockName)
	}
	return ctx.Verify(input, certificate)
}

// RecoveryCrypto verifies each recovery share before counting it.
type RecoveryCrypto interface {
	ValidateSigner(from int, signature []byte, n, f int) error
	VerifyShare(message, signature []byte) error
}

// RecoveryCryptoDomains binds a collector to its immutable certificate domain.
type RecoveryCryptoDomains interface {
	ForDomain(domain string) (RecoveryCrypto, error)
}
