package thressign

type SupportCrypto interface {
	Candidate(from int, share SignShare) error
}
