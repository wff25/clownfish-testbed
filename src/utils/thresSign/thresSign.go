package thressign

type PublicKey any

type Signature []byte

type KeyShare any

type SignShare []byte

type ThresSignMethod interface {
	Name() string
	NewKeys(total uint, threshold uint) (PublicKey, []KeyShare, error)
	Sign(msg []byte, keyShare KeyShare, pubKey PublicKey) (SignShare, error)
	VerifyShare(msg []byte, sigShare SignShare, pubKey PublicKey) error
	Combine(msg []byte, sigShares []SignShare, pubKey PublicKey) (Signature, error)
	Verify(msg []byte, sig Signature, pubKey PublicKey) error
}

type ThresSignContext struct {
	auth     *AuthContext   // Bound once before protocol startup.
	Recovery RecoveryCrypto // Recovery verifier fixed at startup.
	Support  SupportCrypto  // Set once before protocol startup.
	CBC      CBCCrypto      // Fixed at startup.
	Method   ThresSignMethod
	PubKey   PublicKey
	KeyShare KeyShare
}

func NewThresSignContext(method ThresSignMethod, pubKey PublicKey, keyShare KeyShare) *ThresSignContext {
	return &ThresSignContext{
		Method:   method,
		PubKey:   pubKey,
		KeyShare: keyShare,
	}
}

func (ctx *ThresSignContext) Sign(msg []byte) (SignShare, error) {
	share, err := ctx.Method.Sign(msg, ctx.KeyShare, ctx.PubKey)

	return share, err
}

func (ctx *ThresSignContext) VerifyShare(msg []byte, sigShare SignShare) error {
	err := ctx.Method.VerifyShare(msg, sigShare, ctx.PubKey)

	return err
}

func (ctx *ThresSignContext) Combine(msg []byte, sigShares []SignShare) (Signature, error) {
	sig, err := ctx.Method.Combine(msg, sigShares, ctx.PubKey)

	return sig, err
}

func (ctx *ThresSignContext) Verify(msg []byte, sig Signature) error {
	err := ctx.Method.Verify(msg, sig, ctx.PubKey)

	return err
}
