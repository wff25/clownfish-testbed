package thressign

// CombineVerified accepts only individually verified shares.
type CBCCrypto interface {
	Committee() CBCCommittee
	CandidateShare(from int, msg, sig []byte) (any, error)
	CombineCandidates(msg []byte, candidates []any, n, f int) (Signature, error)
	VerifyShare(from int, msg, sig []byte) (any, error)
	CombineVerified(msg []byte, tokens []any) (Signature, error)
}

type CBCCommittee struct {
	N, Threshold int
	Session      string
}
