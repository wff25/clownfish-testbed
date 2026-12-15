package worker

import (
	"clownfish/src/consensus/component"
	"clownfish/src/utils/serialize"
	"context"
	"sync"
	"time"
)

// Yield after one batch to give other digests a turn.
const workerBatchFetchRunners = 4
const workerBatchFetchPeers = 3
const workerBatchFetchTimeout = 300 * time.Millisecond

type batchFetchTask struct {
	ref  *BatchInfo
	done chan struct{}
	once sync.Once
}

func (w *Worker) ensureBatchFetch(ref *BatchInfo) {
	if w.network == nil || ref == nil || len(ref.Digest) == 0 || w.context.Err() != nil {
		return
	}
	key := ref.DigestKey()
	w.batchFetchLock.Lock()
	if w.context.Err() != nil || w.batchFetchStarted[key] {
		w.batchFetchLock.Unlock()
		return
	}
	task := &batchFetchTask{ref: cloneBatchInfo(ref), done: make(chan struct{})}
	w.batchFetchStarted[key] = true
	w.batchFetchTasks[key] = task
	w.batchFetchLock.Unlock()
	added := w.batchFetcher.Enqueue(key, component.PrimaryFetchJob{
		Needs: func() bool { return !w.hasFetchBatch(task.ref) }, Complete: task.done,
		Peers: func(tried map[int]bool) []int { return w.getBatchFetchCandidates(task.ref, tried) },
		Request: func(ctx context.Context, to int) error {
			if w.requestBatchContext(ctx, task.ref, to) {
				task.once.Do(func() { close(task.done) })
			}
			return nil
		},
		Finish: func() {
			w.batchFetchLock.Lock()
			if w.batchFetchTasks[key] == task {
				delete(w.batchFetchStarted, key)
				delete(w.batchFetchTasks, key)
			}
			w.batchFetchLock.Unlock()
		},
	})
	if !added {
		w.batchFetchLock.Lock()
		delete(w.batchFetchStarted, key)
		delete(w.batchFetchTasks, key)
		w.batchFetchLock.Unlock()
	}
}

// Ordinary delivery also wakes pending recovery.
func (w *Worker) notifyBatchFetched(key string) {
	w.batchFetchLock.Lock()
	task := w.batchFetchTasks[key]
	w.batchFetchLock.Unlock()
	if task != nil {
		task.once.Do(func() { close(task.done) })
	}
}

func (w *Worker) hasFetchBatch(ref *BatchInfo) bool {
	w.batchLock.Lock()
	_, ok := w.resolveWorkerBatchLocked(ref)
	w.batchLock.Unlock()
	return ok
}

func (w *Worker) getBatchFetchCandidates(ref *BatchInfo, tried map[int]bool) []int {
	// Each sweep samples all peers.
	candidates := make([]int, 0, max(0, w.n-1))
	for id := range w.n {
		if id != w.id && !tried[id] {
			candidates = append(candidates, id)
		}
	}
	if len(candidates) == 0 {
		clear(tried)
		for id := range w.n {
			if id != w.id {
				candidates = append(candidates, id)
			}
		}
	}
	w.batchFetchLock.Lock()
	w.batchFetchRandom.Shuffle(len(candidates), func(i, j int) { candidates[i], candidates[j] = candidates[j], candidates[i] })
	w.batchFetchLock.Unlock()
	return candidates
}

func (w *Worker) requestBatchContext(ctx context.Context, ref *BatchInfo, to int) bool {
	if ref == nil || w.network == nil || to == w.id {
		return false
	}
	if ctx.Err() != nil || w.hasFetchBatch(ref) {
		return false
	}
	req := serialize.Serialize(newFetchReqWireMessage(ref.Digest))
	if ctx.Err() != nil || w.hasFetchBatch(ref) {
		return false
	}
	reply, err := w.network.Request(ctx, to, req)
	if err != nil || ctx.Err() != nil {
		return false
	}
	if len(reply) == 0 {
		return false
	}
	msg, err := parseWorkerWireMessage(reply)
	if err != nil || msg.Type != workerWireTypeFetchResp || msg.Batch == nil {
		return false
	}
	// Recompute the digest from the received transactions.
	if !msg.Batch.Digest.Equal(ref.Digest) || !computeBatchDigest(msg.Batch.FromID, msg.Batch.Transactions).Equal(ref.Digest) {
		return false
	}
	w.handleReceivedBatch(msg.Batch, nil)
	return true
}
