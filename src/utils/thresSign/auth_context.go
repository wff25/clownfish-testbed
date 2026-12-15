package thressign

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"strings"
)

const (
	PurposeSailfishCBC  = "Sailfish/CBC"
	PurposeClownfishCBC = "Clownfish/CBC"
	PurposeFastVote     = "clownfish/fastvote/v2"
	PurposeNoVote       = "consensus/novote/v1"
	PurposeTimeout      = "consensus/timeout/v1"
	PurposeNewRound     = "clownfish/newround/prev-round/v1"
)

// AuthContext binds the session to the committee's public polynomial.
type AuthContext struct {
	session, committee, id string
	n, threshold           int
	prefix                 []byte
}

func appendAuthField(out, field []byte) []byte {
	var size [8]byte
	binary.BigEndian.PutUint64(size[:], uint64(len(field)))
	out = append(out, size[:]...)
	return append(out, field...)
}

func NewAuthContext(session, committee string, n, threshold int) (*AuthContext, error) {
	material, err := hex.DecodeString(committee)
	if strings.TrimSpace(session) == "" || len(material) != sha256.Size || err != nil || hex.EncodeToString(material) != committee || n < 1 || threshold < 1 || threshold > n {
		return nil, errors.New("invalid authentication session/committee/threshold")
	}
	prefix := appendAuthField(nil, []byte("clownfish/auth-context/v1"))
	prefix = appendAuthField(prefix, []byte(session))
	prefix = appendAuthField(prefix, material)
	var number [8]byte
	binary.BigEndian.PutUint64(number[:], uint64(n))
	prefix = append(prefix, number[:]...)
	binary.BigEndian.PutUint64(number[:], uint64(threshold))
	prefix = append(prefix, number[:]...)
	digest := sha256.Sum256(prefix)
	return &AuthContext{session: session, committee: committee, id: hex.EncodeToString(digest[:]), n: n, threshold: threshold, prefix: prefix}, nil
}

func (a *AuthContext) Session() string   { return a.session }
func (a *AuthContext) Committee() string { return a.committee }
func (a *AuthContext) N() int            { return a.n }
func (a *AuthContext) Threshold() int    { return a.threshold }
func (a *AuthContext) ID() string        { return a.id }

// BindAuthContext rejects changes to the session or committee.
func (ctx *ThresSignContext) BindAuthContext(auth *AuthContext) error {
	if ctx == nil || auth == nil || ctx.Method == nil || ctx.PubKey == nil {
		return errors.New("missing authentication key/context")
	}
	public, ok := ctx.PubKey.(interface{ MarshalBinary() ([]byte, error) })
	if !ok {
		return errors.New("authentication public key lacks canonical encoding")
	}
	material, err := public.MarshalBinary()
	if err != nil {
		return err
	}
	digest := sha256.Sum256(material)
	if hex.EncodeToString(digest[:]) != auth.Committee() {
		return errors.New("authentication committee differs from actual public key")
	}
	if ctx.auth != nil && ctx.auth.ID() != auth.ID() {
		return errors.New("authentication context already bound")
	}
	if ctx.auth == nil {
		ctx.auth = auth
	}
	return nil
}

func (ctx *ThresSignContext) AuthContext() *AuthContext {
	if ctx == nil {
		return nil
	}
	return ctx.auth
}

func (ctx *ThresSignContext) AuthBytes(purpose string, message []byte) ([]byte, error) {
	if ctx == nil || ctx.auth == nil {
		return nil, errors.New("missing immutable authentication context")
	}
	switch purpose {
	case PurposeSailfishCBC, PurposeClownfishCBC, PurposeFastVote, PurposeNoVote, PurposeTimeout, PurposeNewRound:
	default:
		return nil, errors.New("unknown authentication purpose")
	}
	if len(message) == 0 {
		return nil, errors.New("empty authentication message")
	}
	out := make([]byte, len(ctx.auth.prefix), len(ctx.auth.prefix)+16+len(purpose)+len(message))
	copy(out, ctx.auth.prefix)
	out = appendAuthField(out, []byte(purpose))
	return appendAuthField(out, message), nil
}

func (ctx *ThresSignContext) SignFor(purpose string, message []byte) (SignShare, error) {
	input, err := ctx.AuthBytes(purpose, message)
	if err != nil {
		return nil, err
	}
	return ctx.Sign(input)
}

func (ctx *ThresSignContext) VerifyShareFor(purpose string, message []byte, signature SignShare) error {
	input, err := ctx.AuthBytes(purpose, message)
	if err != nil {
		return err
	}
	return ctx.VerifyShare(input, signature)
}

func (ctx *ThresSignContext) CombineFor(purpose string, message []byte, signatures []SignShare) (Signature, error) {
	input, err := ctx.AuthBytes(purpose, message)
	if err != nil {
		return nil, err
	}
	return ctx.Combine(input, signatures)
}

func (ctx *ThresSignContext) VerifyFor(purpose string, message []byte, signature Signature) error {
	input, err := ctx.AuthBytes(purpose, message)
	if err != nil {
		return err
	}
	return ctx.Verify(input, signature)
}
