package dag

import (
	"context"
	"math/rand"
	"time"

	"clownfish/src/consensus/component"
	"clownfish/src/utils/serialize"
)

const primaryFetchBatchTimeout = 300 * time.Millisecond

func (dag *Clownfish) ensurePayloadFetch(name string, proposer int) {
	handler, ok := dag.network.getCBCHandler(name)
	if !ok || !handler.NeedsFetch() {
		return
	}
	dag.fetchLock.Lock()
	if dag.fetchStarted[name] {
		dag.fetchLock.Unlock()
		return
	}
	dag.fetchStarted[name] = true
	dag.fetchLock.Unlock()
	added := dag.network.primaryFetcher.Enqueue(name, component.PrimaryFetchJob{
		Needs: handler.NeedsFetch, Complete: handler.BodyDone(),
		Peers:   func(tried map[int]bool) []int { return dag.getFetchCandidates(name, tried) },
		Request: func(ctx context.Context, to int) error { return dag.network.requestPayloadContext(ctx, name, to) },
		Finish:  func() { dag.fetchLock.Lock(); delete(dag.fetchStarted, name); dag.fetchLock.Unlock() },
	})
	if !added {
		dag.fetchLock.Lock()
		delete(dag.fetchStarted, name)
		dag.fetchLock.Unlock()
	}
}

func (dag *Clownfish) getFetchCandidates(name string, tried map[int]bool) []int {
	peers := make([]int, 0, dag.n-1)
	for peer := 0; peer < dag.n; peer++ {
		if peer != dag.network.I() && !tried[peer] {
			peers = append(peers, peer)
		}
	}
	rand.Shuffle(len(peers), func(i, j int) { peers[i], peers[j] = peers[j], peers[i] })
	return peers
}

func (dag *Clownfish) CancelPayloadFetch(name string) { dag.network.primaryFetcher.Cancel(name) }
func (dag *Clownfish) StopPayloadFetch() {
	if dag.newround != nil {
		dag.newround.cancel()
	}
	dag.network.primaryFetcher.Close()
}

func (n *network) requestPayloadContext(ctx context.Context, name string, to int) error {
	handler, ok := n.getCBCHandler(name)
	if !ok || !handler.authorizeFetchPeer(to) {
		return nil
	}
	data, err := handler.BuildFetchRequest()
	if err != nil {
		return err
	}
	msg := Message{From: n.I(), InstanceId: name, MsgBytes: data}
	wire := serialize.Serialize(msg)
	if ctx.Err() != nil || !handler.NeedsFetch() {
		return nil
	}
	return n.network.WriteContext(ctx, wire, to)
}

// Configure retries before starting the network.
func (dag *Clownfish) SetFetchRetry(retry time.Duration) {
	if retry <= 0 {
		retry = primaryFetchBatchTimeout
	}
	dag.network.primaryFetcher.Configure(component.FetchRunnersForRetry(retry), retry)
}
