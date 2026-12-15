package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"go.dedis.ch/kyber/v4/share"

	"clownfish/src/network/v2"
	"clownfish/src/node"
	thressign "clownfish/src/utils/thresSign"
	"clownfish/src/utils/thresSign/tbls"
	"clownfish/src/worker"
)

func validateRun(c RunConfig, n node.NodeConfig, w worker.WorkerConfig, netconf network.NetworkConfig, k KeyPairs) error {
	if err := n.ValidateByzantineConfig(); err != nil {
		return err
	}
	if err := validateCBCKeyMaterial(n.N, n.F, k); err != nil {
		return err
	}
	if err := n.ValidateWorkload(w); err != nil {
		return err
	}
	if n.N < 1 || n.F < 0 || n.N < 3*n.F+1 {
		return fmt.Errorf("invalid N/F: %d/%d", n.N, n.F)
	}
	if len(k.KeyShares) != n.N || len(netconf.AddressList) != n.N {
		return fmt.Errorf("N/keys/network mismatch: %d/%d/%d", n.N, len(k.KeyShares), len(netconf.AddressList))
	}
	if c.RemoteMode {
		total := 0
		for _, r := range c.AWSNodeConfigs {
			total += r.Num
		}
		if total != n.N {
			return fmt.Errorf("N=%d differs from regional host count=%d", n.N, total)
		}
	}
	if !n.DirectPayload() {
		return nil
	}
	if c.RemoteMode && !pinnedImage.MatchString(c.DockerImage) {
		return fmt.Errorf("direct payload AWS image must be pinned by registry digest")
	}
	if n.CrashEnabled {
		return fmt.Errorf("direct payload currently supports failure-free runs only")
	}
	return nil
}

func validateCBCKeyMaterial(n, f int, k KeyPairs) error {
	threshold, e := thressign.Threshold(n, f)
	if e != nil {
		return e
	}
	m := tbls.NewTBLS(nil, nil)
	pub, err := m.DecodePubKey(k.PublicKey)
	if err != nil {
		return fmt.Errorf("CBC public key decode: %w", err)
	}
	if pub.N != n || pub.Poly.Threshold() != threshold || len(k.KeyShares) != n {
		return fmt.Errorf("CBC generated key N/threshold/member mismatch")
	}
	for i, encoded := range k.KeyShares {
		key, err := m.DecodeKeyShare(encoded)
		if err != nil || key.I != i+1 || !pub.Poly.Check((*share.PriShare)(key)) {
			return fmt.Errorf("CBC generated key binding mismatch at node %d", i)
		}
	}
	return nil
}

const payloadCollectors = 4
const payloadPollTimeout = 5 * time.Second

func writeAtomicJSON(path string, v any) error {
	b, e := json.MarshalIndent(v, "", "  ")
	if e != nil {
		return e
	}
	if e = os.WriteFile(path+".tmp", b, 0644); e != nil {
		return e
	}
	return os.Rename(path+".tmp", path)
}

func savePayloadStatus(dir string, missing map[int]string) error {
	return writeAtomicJSON(filepath.Join(dir, "payload_status.json"), struct {
		Complete bool           `json:"complete"`
		Missing  map[int]string `json:"missing"`
		At       string         `json:"collected_at"`
	}{len(missing) == 0, missing, time.Now().UTC().Format(time.RFC3339Nano)})
}

func awaitPayloads(ids []int, dir string, deadline time.Time, poll func(context.Context, int) (bool, string)) error {
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	missing := map[int]string{}
	for _, id := range ids {
		missing[id] = "not collected"
	}
	for len(missing) > 0 && ctx.Err() == nil {
		type result struct {
			id     int
			ok     bool
			reason string
		}
		jobs := make(chan int, len(missing))
		results := make(chan result, len(missing))
		for id := range missing {
			jobs <- id
		}
		close(jobs)
		var workers sync.WaitGroup
		for range min(payloadCollectors, len(missing)) {
			workers.Add(1)
			go func() {
				defer workers.Done()
				for id := range jobs {
					if err := ctx.Err(); err != nil {
						results <- result{id, false, err.Error()}
						continue
					}
					ok, why := poll(ctx, id)
					results <- result{id, ok, why}
				}
			}()
		}
		// Let all writers finish before retrying.
		workers.Wait()
		close(results)
		for r := range results {
			if r.ok {
				delete(missing, r.id)
			} else {
				missing[r.id] = r.reason
			}
		}
		if len(missing) > 0 && ctx.Err() == nil {
			timer := time.NewTimer(250 * time.Millisecond)
			select {
			case <-timer.C:
			case <-ctx.Done():
			}
			timer.Stop()
		}
	}
	if e := savePayloadStatus(dir, missing); e != nil {
		return e
	}
	if len(missing) > 0 {
		return fmt.Errorf("incomplete payload results for nodes %v", missing)
	}
	return nil
}

type controlSender interface {
	SendSyncContext(context.Context, string, int, []byte, chan []byte) error
}

func trafficControlCommand(config RunConfig) string {
	tcCmd := `set -e
	DEV=$(ip route show default | awk '{print $5}')
	sudo tc qdisc del dev $DEV root 2>/dev/null || true
	sudo tc qdisc del dev $DEV ingress 2>/dev/null || true
	`
	if config.UseTC {
		tcCmd += fmt.Sprintf(`
		sudo tc qdisc add dev $DEV root handle 1: htb default 30
		sudo tc class add dev $DEV parent 1: classid 1:1 htb rate %dmbit ceil %dmbit
		sudo tc class add dev $DEV parent 1:1 classid 1:10 htb rate %dmbit ceil %dmbit prio 0
		sudo tc class add dev $DEV parent 1:1 classid 1:20 htb rate %dmbit ceil %dmbit prio 1
		sudo tc filter add dev $DEV protocol ip parent 1: prio 1 u32 match ip dport %d 0xffff flowid 1:10
		sudo tc filter add dev $DEV protocol ip parent 1: prio 1 u32 match ip dport %d 0xffff flowid 1:20
		sudo tc class add dev $DEV parent 1:1 classid 1:30 htb rate %dmbit ceil %dmbit`,
			config.Rate, config.Ceil,
			config.P2PRate, config.P2PCeil,
			config.WorkerRate, config.WorkerCeil,
			config.P2PPort, config.P2PPort+1, config.Rate/2, config.Ceil)
	}
	return tcCmd
}
