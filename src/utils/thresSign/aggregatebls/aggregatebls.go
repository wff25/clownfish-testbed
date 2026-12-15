package aggregatebls

import (
	"bytes"
	"crypto/cipher"
	"encoding/gob"
	"errors"
	"fmt"

	"go.dedis.ch/kyber/v4"
	"go.dedis.ch/kyber/v4/pairing"
	"go.dedis.ch/kyber/v4/sign"
	"go.dedis.ch/kyber/v4/sign/bdn"

	thressign "clownfish/src/utils/thresSign"
)

type AggregateBLS struct {
	suite  pairing.Suite
	random cipher.Stream
}

func NewAggregateBLS(suite pairing.Suite, random cipher.Stream) *AggregateBLS {
	if suite == nil {
		suite = pairing.NewSuiteBn256()
	}
	if random == nil {
		random = suite.RandomStream()
	}
	return &AggregateBLS{
		suite:  suite,
		random: random,
	}
}

func (a *AggregateBLS) Name() string {
	return "aggregate_bls"
}

func (a *AggregateBLS) DecodePubKey(dat []byte) (*PublicKey, error) {
	buf := bytes.NewBuffer(dat)
	dec := gob.NewDecoder(buf)
	pk := PublicKey{}
	if err := dec.Decode(&pk.N); err != nil {
		return nil, err
	}
	if err := dec.Decode(&pk.Threshold); err != nil {
		return nil, err
	}
	var count int
	if err := dec.Decode(&count); err != nil {
		return nil, err
	}
	if count != pk.N {
		return nil, fmt.Errorf("public key count %d does not match N %d", count, pk.N)
	}
	pk.Keys = make([]kyber.Point, count)
	for i := range pk.Keys {
		var data []byte
		if err := dec.Decode(&data); err != nil {
			return nil, err
		}
		key := a.suite.G2().Point()
		if err := key.UnmarshalBinary(data); err != nil {
			return nil, err
		}
		pk.Keys[i] = key
	}
	if err := validatePublicKey(&pk); err != nil {
		return nil, err
	}
	return &pk, nil
}

func (a *AggregateBLS) DecodeKeyShare(dat []byte) (*KeyShare, error) {
	buf := bytes.NewBuffer(dat)
	dec := gob.NewDecoder(buf)
	ks := KeyShare{}
	if err := dec.Decode(&ks.ID); err != nil {
		return nil, err
	}
	var data []byte
	if err := dec.Decode(&data); err != nil {
		return nil, err
	}
	ks.Key = a.suite.G2().Scalar()
	if err := ks.Key.UnmarshalBinary(data); err != nil {
		return nil, err
	}
	return &ks, nil
}

func (a *AggregateBLS) NewKeys(total uint, threshold uint) (thressign.PublicKey, []thressign.KeyShare, error) {
	if total == 0 {
		return nil, nil, errors.New("total must be positive")
	}
	if threshold == 0 || threshold > total {
		return nil, nil, errors.New("threshold must be in 1..total")
	}
	n := int(total)
	publics := make([]kyber.Point, n)
	keyShares := make([]thressign.KeyShare, n)
	for i := 0; i < n; i++ {
		private, public := bdn.NewKeyPair(a.suite, a.random)
		publics[i] = public
		keyShares[i] = &KeyShare{ID: i, Key: private}
	}
	return &PublicKey{
		N:         n,
		Threshold: int(threshold),
		Keys:      publics,
	}, keyShares, nil
}

func (a *AggregateBLS) Sign(msg []byte, keyShare thressign.KeyShare, pubKey thressign.PublicKey) (thressign.SignShare, error) {
	ks, ok := keyShare.(*KeyShare)
	if !ok {
		return nil, errors.New("invalid key share")
	}
	pk, ok := pubKey.(*PublicKey)
	if !ok {
		return nil, errors.New("invalid public key")
	}
	if ks.ID < 0 || ks.ID >= pk.N {
		return nil, errors.New("signer id out of range")
	}
	sig, err := bdn.Sign(a.suite, ks.Key, msg)
	if err != nil {
		return nil, err
	}
	return encodeSignShare(signShareWire{SignerID: ks.ID, Signature: sig})
}

func (a *AggregateBLS) VerifyShare(msg []byte, sigShare thressign.SignShare, pubKey thressign.PublicKey) error {
	pk, ok := pubKey.(*PublicKey)
	if !ok {
		return errors.New("invalid public key")
	}
	share, err := decodeSignShare(sigShare)
	if err != nil {
		return err
	}
	if share.SignerID < 0 || share.SignerID >= pk.N {
		return errors.New("signer id out of range")
	}
	return bdn.Verify(a.suite, pk.Keys[share.SignerID], msg, share.Signature)
}

func (a *AggregateBLS) Combine(msg []byte, sigShares []thressign.SignShare, pubKey thressign.PublicKey) (thressign.Signature, error) {
	pk, ok := pubKey.(*PublicKey)
	if !ok {
		return nil, errors.New("invalid public key")
	}
	if err := validatePublicKey(pk); err != nil {
		return nil, err
	}
	bySigner := make(map[int][]byte, len(sigShares))
	for _, rawShare := range sigShares {
		share, err := decodeSignShare(rawShare)
		if err != nil {
			return nil, err
		}
		if share.SignerID < 0 || share.SignerID >= pk.N {
			return nil, errors.New("signer id out of range")
		}
		if _, exists := bySigner[share.SignerID]; exists {
			return nil, errors.New("duplicate signer share")
		}
		bySigner[share.SignerID] = share.Signature
	}
	if len(bySigner) < pk.Threshold {
		return nil, errors.New("not enough unique signers")
	}
	return a.combineDecodedShares(bySigner, pk)
}

func (a *AggregateBLS) CombineMultiSignature(msg []byte, sigShares []thressign.SignShare, pubKey thressign.PublicKey) (thressign.Signature, []int, error) {
	pk, ok := pubKey.(*PublicKey)
	if !ok {
		return nil, nil, errors.New("invalid public key")
	}
	if err := validatePublicKey(pk); err != nil {
		return nil, nil, err
	}
	bySigner := make(map[int][]byte, len(sigShares))
	for _, rawShare := range sigShares {
		share, err := decodeSignShare(rawShare)
		if err != nil {
			return nil, nil, err
		}
		if share.SignerID < 0 || share.SignerID >= pk.N {
			return nil, nil, errors.New("signer id out of range")
		}
		if _, exists := bySigner[share.SignerID]; exists {
			return nil, nil, errors.New("duplicate signer share")
		}
		if err := bdn.Verify(a.suite, pk.Keys[share.SignerID], msg, share.Signature); err != nil {
			return nil, nil, err
		}
		bySigner[share.SignerID] = share.Signature
	}
	if len(bySigner) == 0 {
		return nil, nil, errors.New("not enough unique signers")
	}
	sig, err := a.combineDecodedShares(bySigner, pk)
	if err != nil {
		return nil, nil, err
	}
	signers := make([]int, 0, len(bySigner))
	for signerID := 0; signerID < pk.N; signerID++ {
		if _, ok := bySigner[signerID]; ok {
			signers = append(signers, signerID)
		}
	}
	return sig, signers, nil
}

func (a *AggregateBLS) CombineVerifiedMultiSignature(_ []byte, sigShares []thressign.SignShare, pubKey thressign.PublicKey) (thressign.Signature, []int, error) {
	pk, ok := pubKey.(*PublicKey)
	if !ok {
		return nil, nil, errors.New("invalid public key")
	}
	if err := validatePublicKey(pk); err != nil {
		return nil, nil, err
	}
	bySigner := make(map[int][]byte, len(sigShares))
	for _, rawShare := range sigShares {
		share, err := decodeSignShare(rawShare)
		if err != nil {
			return nil, nil, err
		}
		if share.SignerID < 0 || share.SignerID >= pk.N {
			return nil, nil, errors.New("signer id out of range")
		}
		if _, exists := bySigner[share.SignerID]; exists {
			return nil, nil, errors.New("duplicate signer share")
		}
		bySigner[share.SignerID] = share.Signature
	}
	if len(bySigner) == 0 {
		return nil, nil, errors.New("not enough unique signers")
	}
	sig, err := a.combineDecodedShares(bySigner, pk)
	if err != nil {
		return nil, nil, err
	}
	signers := make([]int, 0, len(bySigner))
	for signerID := 0; signerID < pk.N; signerID++ {
		if _, ok := bySigner[signerID]; ok {
			signers = append(signers, signerID)
		}
	}
	return sig, signers, nil
}

func (a *AggregateBLS) combineDecodedShares(bySigner map[int][]byte, pk *PublicKey) (thressign.Signature, error) {
	mask, err := sign.NewMask(a.suite, pk.Keys, nil)
	if err != nil {
		return nil, err
	}
	sigs := make([][]byte, 0, len(bySigner))
	for signerID := 0; signerID < pk.N; signerID++ {
		sig, ok := bySigner[signerID]
		if !ok {
			continue
		}
		if err := mask.SetBit(signerID, true); err != nil {
			return nil, err
		}
		sigs = append(sigs, sig)
	}
	agg, err := bdn.AggregateSignatures(a.suite, sigs, mask)
	if err != nil {
		return nil, err
	}
	aggBytes, err := agg.MarshalBinary()
	if err != nil {
		return nil, err
	}
	return encodeQC(qcWire{Signature: aggBytes, BitList: mask.Mask()})
}

func (a *AggregateBLS) Verify(msg []byte, sig thressign.Signature, pubKey thressign.PublicKey) error {
	pk, ok := pubKey.(*PublicKey)
	if !ok {
		return errors.New("invalid public key")
	}
	if err := validatePublicKey(pk); err != nil {
		return err
	}
	qc, err := decodeQC(sig)
	if err != nil {
		return err
	}
	mask, err := sign.NewMask(a.suite, pk.Keys, nil)
	if err != nil {
		return err
	}
	if err := mask.SetMask(qc.BitList); err != nil {
		return err
	}
	if mask.CountEnabled() < pk.Threshold {
		return errors.New("not enough signer bits")
	}
	aggKey, err := bdn.AggregatePublicKeys(a.suite, mask)
	if err != nil {
		return err
	}
	return bdn.Verify(a.suite, aggKey, msg, qc.Signature)
}

func (a *AggregateBLS) VerifyMultiSignature(msg []byte, sig thressign.Signature, pubKey thressign.PublicKey, expectedSigners []int) error {
	pk, ok := pubKey.(*PublicKey)
	if !ok {
		return errors.New("invalid public key")
	}
	if err := validatePublicKey(pk); err != nil {
		return err
	}
	qc, err := decodeQC(sig)
	if err != nil {
		return err
	}
	mask, err := sign.NewMask(a.suite, pk.Keys, nil)
	if err != nil {
		return err
	}
	if err := mask.SetMask(qc.BitList); err != nil {
		return err
	}
	if mask.CountEnabled() == 0 {
		return errors.New("not enough signer bits")
	}
	signers, err := signerListFromMask(mask, pk.N)
	if err != nil {
		return err
	}
	if !sameSignerSet(signers, expectedSigners) {
		return errors.New("signer bit list does not match declared signers")
	}
	aggKey, err := bdn.AggregatePublicKeys(a.suite, mask)
	if err != nil {
		return err
	}
	return bdn.Verify(a.suite, aggKey, msg, qc.Signature)
}

func (a *AggregateBLS) SignersFromSignature(sig thressign.Signature, pubKey thressign.PublicKey) ([]int, error) {
	pk, ok := pubKey.(*PublicKey)
	if !ok {
		return nil, errors.New("invalid public key")
	}
	if err := validatePublicKey(pk); err != nil {
		return nil, err
	}
	qc, err := decodeQC(sig)
	if err != nil {
		return nil, err
	}
	mask, err := sign.NewMask(a.suite, pk.Keys, nil)
	if err != nil {
		return nil, err
	}
	if err := mask.SetMask(qc.BitList); err != nil {
		return nil, err
	}
	return signerListFromMask(mask, pk.N)
}

func SignerFromShare(sigShare thressign.SignShare) (int, error) {
	share, err := decodeSignShare(sigShare)
	if err != nil {
		return -1, err
	}
	return share.SignerID, nil
}

func validatePublicKey(pk *PublicKey) error {
	if pk == nil {
		return errors.New("nil public key")
	}
	if pk.N <= 0 {
		return errors.New("N must be positive")
	}
	if pk.Threshold <= 0 || pk.Threshold > pk.N {
		return errors.New("threshold must be in 1..N")
	}
	if len(pk.Keys) != pk.N {
		return errors.New("public key roster length mismatch")
	}
	return nil
}

func signerListFromMask(mask *sign.Mask, n int) ([]int, error) {
	signers := make([]int, 0, mask.CountEnabled())
	bits := mask.Mask()
	for byteIndex, b := range bits {
		for j := uint(0); j < 8; j++ {
			if b&(byte(1)<<uint(j&7)) == 0 {
				continue
			}
			signerID := byteIndex*8 + int(j)
			if signerID >= n {
				return nil, errors.New("signer bit out of range")
			}
			signers = append(signers, signerID)
		}
	}
	return signers, nil
}

func sameSignerSet(a []int, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	seen := make(map[int]bool, len(a))
	for _, signer := range a {
		if seen[signer] {
			return false
		}
		seen[signer] = true
	}
	for _, signer := range b {
		if !seen[signer] {
			return false
		}
		delete(seen, signer)
	}
	return len(seen) == 0
}

func encodeSignShare(share signShareWire) (thressign.SignShare, error) {
	var buf bytes.Buffer
	if err := gob.NewEncoder(&buf).Encode(share); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func decodeSignShare(data []byte) (signShareWire, error) {
	var share signShareWire
	if err := gob.NewDecoder(bytes.NewBuffer(data)).Decode(&share); err != nil {
		return share, err
	}
	if len(share.Signature) == 0 {
		return share, errors.New("empty signature share")
	}
	return share, nil
}

func encodeQC(qc qcWire) (thressign.Signature, error) {
	var buf bytes.Buffer
	if err := gob.NewEncoder(&buf).Encode(qc); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func decodeQC(data []byte) (qcWire, error) {
	var qc qcWire
	if err := gob.NewDecoder(bytes.NewBuffer(data)).Decode(&qc); err != nil {
		return qc, err
	}
	if len(qc.Signature) == 0 {
		return qc, errors.New("empty aggregate signature")
	}
	if len(qc.BitList) == 0 {
		return qc, errors.New("empty signer bit list")
	}
	return qc, nil
}

// ValidateCBCSigner uses zero-based signer IDs.
func (a *AggregateBLS) ValidateCBCSigner(pub thressign.PublicKey, from, n int, sig []byte) error {
	pk, ok := pub.(*PublicKey)
	if !ok || pk.N != n || from < 0 || from >= n {
		return errors.New("CBC committee/member mismatch")
	}
	signed, err := decodeSignShare(sig)
	if err != nil {
		return err
	}
	if signed.SignerID != from {
		return errors.New("CBC signer mismatch")
	}
	return nil
}
