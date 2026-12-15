package worker

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math"
	"time"

	"clownfish/src/utils/hashTools"
)

type Transaction []byte

type TransactionInfo struct {
	ID         int
	Index      int
	ArriveTime float64 // exact arrive time = start_time + ArriveTime (in ns)
}

type transactionKey struct {
	ID    int
	Index int
}

type BatchInfo struct {
	FromID        int            `json:"from_id"`
	IndexFrom     int            `json:"index_from,omitempty"`
	IndexTo       int            `json:"index_to,omitempty"`
	AvgArriveTime float64        `json:"avg_arrive_time,omitempty"`
	Digest        hashTools.Hash `json:"digest,omitempty"`
	TxCount       int            `json:"tx_count,omitempty"`
	CertifiedBy   []int          `json:"certified_by,omitempty"`

	WorkerSendStartUnixNano int64 `json:"worker_send_start_unix_nano,omitempty"`
	WorkerCertifiedUnixNano int64 `json:"worker_certified_unix_nano,omitempty"`
	LatencyAdjustmentNs     int64 `json:"latency_adjustment_ns,omitempty"`
}

func (b *BatchInfo) Count() int {
	if b == nil {
		return 0
	}
	if b.TxCount > 0 {
		return b.TxCount
	}
	if b.IndexTo > b.IndexFrom {
		return b.IndexTo - b.IndexFrom
	}
	return 0
}

func (b *BatchInfo) DigestKey() string {
	if b == nil {
		return ""
	}
	if len(b.Digest) > 0 {
		return b.Digest.String()
	}
	return legacyBatchKey(b.FromID, b.IndexFrom, b.IndexTo)
}

type Batch struct {
	BatchInfo
	Transactions []Transaction `json:"transactions"`
}

func computeBatchDigest(fromID int, txs []Transaction) hashTools.Hash {
	// Gob type IDs vary by process, so hash the fields directly.
	h := sha256.New()
	h.Write([]byte("clownfish.worker.batch/v1\x00"))
	var field [8]byte
	binary.LittleEndian.PutUint64(field[:], uint64(fromID))
	h.Write(field[:])
	binary.LittleEndian.PutUint64(field[:], uint64(len(txs)))
	h.Write(field[:])
	for _, tx := range txs {
		binary.LittleEndian.PutUint64(field[:], uint64(len(tx)))
		h.Write(field[:])
		h.Write(tx)
	}
	return hashTools.Hash(h.Sum(nil))
}

func legacyBatchKey(fromID, indexFrom, indexTo int) string {
	return fmt.Sprintf("%d:%d:%d", fromID, indexFrom, indexTo)
}

func (b *Batch) EnsureMetadata() {
	if b == nil {
		return
	}
	if b.TxCount == 0 {
		b.TxCount = len(b.Transactions)
	}
	if b.IndexTo == 0 && b.TxCount > 0 {
		b.IndexTo = b.IndexFrom + b.TxCount
	}
	if len(b.Digest) == 0 {
		b.Digest = computeBatchDigest(b.FromID, b.Transactions)
	}
	if b.AvgArriveTime == 0 && len(b.Transactions) > 0 {
		for _, tx := range b.Transactions {
			b.AvgArriveTime += (&Worker{}).parseTransaction(tx).ArriveTime
		}
		b.AvgArriveTime /= float64(len(b.Transactions))
	}
}

func (w *Worker) newTransactionInfo(index int, time float64) *TransactionInfo {
	return &TransactionInfo{
		ID:         w.id,
		Index:      index,
		ArriveTime: time,
	}
}

func (w *Worker) transactionBytes(info *TransactionInfo) Transaction {
	bytes := make([]byte, 256)
	binary.LittleEndian.PutUint64(bytes[0:8], uint64(info.ID))
	binary.LittleEndian.PutUint64(bytes[8:16], uint64(info.Index))
	binary.LittleEndian.PutUint64(bytes[16:24], math.Float64bits(info.ArriveTime))
	return bytes
}

func (w *Worker) parseTransaction(tx Transaction) *TransactionInfo {
	id := int(binary.LittleEndian.Uint64(tx[0:8]))
	index := int(binary.LittleEndian.Uint64(tx[8:16]))
	arriveTime := math.Float64frombits(binary.LittleEndian.Uint64(tx[16:24]))
	return &TransactionInfo{
		ID:         id,
		Index:      index,
		ArriveTime: arriveTime,
	}
}

func infinityTime() float64 {
	return math.Inf(1)
}

func (w *Worker) currentRelativeTimeUnsafe() float64 {
	if w.startTime.IsZero() {
		return 0
	}
	return float64(time.Since(w.startTime).Nanoseconds())
}

func (w *Worker) effectiveArrivalRateUnsafe() float64 {
	if w.config.ArrivalRate <= 0 {
		return 0
	}
	if !w.arrivalGateEnabled {
		return w.config.ArrivalRate
	}
	if !w.arrivalGateActive || w.arrivalGateScale <= 0 {
		return 0
	}
	return w.config.ArrivalRate * w.arrivalGateScale
}

func (w *Worker) scheduleNextArrivalFromUnsafe(baseRel float64) {
	rate := w.effectiveArrivalRateUnsafe()
	if rate <= 0 {
		w.nextArriveTime = infinityTime()
		return
	}
	w.nextArriveTime = baseRel + w.rand.ExpFloat64()/rate*1e9
}

func (w *Worker) updateArrivalGateUnsafe(activeProposers []int) {
	if !w.arrivalGateEnabled {
		return
	}
	active := containsNodeID(activeProposers, w.id)
	scale := 0.0
	if active && len(activeProposers) > 0 {
		scale = float64(w.n) / float64(len(activeProposers))
	}
	oldInitialized := w.arrivalGateInitialized
	oldActive := w.arrivalGateActive
	changed := !w.arrivalGateInitialized ||
		w.arrivalGateActive != active ||
		(active && w.arrivalGateScale != scale)
	w.arrivalGateInitialized = true
	w.arrivalGateActive = active
	w.arrivalGateScale = scale
	if !changed {
		return
	}
	nowRel := w.currentRelativeTimeUnsafe()
	if (!oldInitialized || oldActive != active) && nowRel > w.prevProposeTime {
		w.prevProposeTime = nowRel
	}
	if !active {
		w.nextArriveTime = infinityTime()
		return
	}
	w.scheduleNextArrivalFromUnsafe(nowRel)
}

func (w *Worker) arriveTransactionUnsafe() {
	txInfo := w.newTransactionInfo(w.nextArriveIdx, w.nextArriveTime)
	w.transactions = append(w.transactions, txInfo)
	if w.angelfishLatencyAccounting && w.rawInactiveDelayActiveInitialized && !w.rawInactiveDelayActive {
		w.rawInactiveDelayStart[txInfo.Index] = w.currentRelativeTimeUnsafe()
	}
	w.nextArriveIdx++
	rate := w.effectiveArrivalRateUnsafe()
	if rate <= 0 {
		w.nextArriveTime = infinityTime()
		return
	}
	w.nextArriveTime += w.rand.ExpFloat64() / rate * 1e9
}

func (w *Worker) generateBatchUnsafe(indexFrom, indexTo int) *Batch {
	w.applyRawInactiveDelayForRangeUnsafe(indexFrom, indexTo)
	batch := &Batch{
		BatchInfo: BatchInfo{
			FromID:        w.id,
			IndexFrom:     indexFrom,
			IndexTo:       indexTo,
			AvgArriveTime: 0,
			TxCount:       indexTo - indexFrom,
		},
		Transactions: make([]Transaction, 0, max(indexTo-indexFrom, 0)),
	}
	for i := indexFrom; i < indexTo; i++ {
		txInfo := w.transactions[i]
		batch.Transactions = append(batch.Transactions, w.transactionBytes(txInfo))
		batch.AvgArriveTime += txInfo.ArriveTime
	}
	if len(batch.Transactions) > 0 {
		batch.AvgArriveTime /= float64(len(batch.Transactions))
	} else {
		batch.AvgArriveTime = w.prevProposeTime
	}
	batch.EnsureMetadata()
	return batch
}

func (w *Worker) arriveBatchUnsafe() (*Batch, time.Duration) {
	if w.arrivalGateEnabled && !w.arrivalGateActive {
		w.nextArriveTime = infinityTime()
		return nil, 0
	}
	until := w.prevProposeTime + float64(100*time.Millisecond)
	limitBySize := w.config.ProposeSize > 0
	untilNum := w.prevProposeIdx + w.config.ProposeSize
	for w.nextArriveTime <= until && (!limitBySize || w.nextArriveIdx < untilNum) {
		w.arriveTransactionUnsafe()
	}
	batch := w.generateBatchUnsafe(w.prevProposeIdx, w.nextArriveIdx)
	w.prevProposeTime = min(w.nextArriveTime, until)
	w.prevProposeIdx = w.nextArriveIdx

	if w.logLevel > 2 {
		if time.Now().After(w.startTime.Add(time.Duration(int64(w.prevProposeTime)))) {
			w.log.Printf("[INFO] Worker %d: Propose batch from %d to %d, (%.2fs late)",
				w.id, batch.IndexFrom, batch.IndexTo, time.Since(w.startTime.Add(time.Duration(int64(w.prevProposeTime)))).Seconds())
		}
	}

	sleepTime := max(time.Until(w.startTime.Add(time.Duration(int64(w.prevProposeTime)))), 0)

	return batch, sleepTime
}

// arriveBatch closes a batch at the size limit or deadline.
func (w *Worker) arriveBatch() *Batch {
	w.lock.Lock()
	batch, sleepTime := w.arriveBatchUnsafe()
	inactive := batch == nil && w.arrivalGateEnabled && !w.arrivalGateActive
	w.lock.Unlock()
	if inactive {
		time.Sleep(100 * time.Millisecond)
		return nil
	}
	time.Sleep(sleepTime)
	return batch
}
