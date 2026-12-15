package main

import (
	"context"
	"fmt"
	"net"
	"path/filepath"
	"strconv"
	"time"

	"clownfish/src/directpayload"
	"clownfish/src/network/v2"
	"clownfish/src/node"
	"clownfish/src/utils/serialize"
)

func directPayloadValid(id int, n node.NodeConfig, d *directpayload.Output, r *node.ResourceOutput) (bool, string) {
	if d == nil || r == nil || !d.Ready || !d.MainFrozen || !r.Ready {
		return false, "not ready"
	}
	if d.SchemaVersion != 1 || d.ProposalFramingBytes != directpayload.FramingBytes || d.WorkloadMode != "direct_payload" || d.NodeID != id || d.PayloadBytes != n.PayloadBytes || d.PayloadSeed != directpayload.Seed {
		return false, "direct payload configuration/schema mismatch"
	}
	if d.WorkerState != "disabled" || r.WorkerState != "disabled" || d.E2EMS != nil || d.ThroughputTPS != nil || r.Start.WorkerSent != 0 || r.End.WorkerSent != 0 {
		return false, "direct payload worker must be disabled"
	}
	if len(d.Errors)+len(r.Start.Errors)+len(r.End.Errors) > 0 {
		return false, fmt.Sprintf("direct payload/resource errors: %v %v %v", d.Errors, r.Start.Errors, r.End.Errors)
	}
	if d.WindowStart <= 0 || d.WindowEnd <= d.WindowStart || d.FollowupEnd < d.WindowEnd || d.DurationSeconds <= 0 || r.WindowStart != d.WindowStart || r.WindowEnd != d.WindowEnd {
		return false, "invalid direct payload measurement window"
	}
	if r.Start.Interface == "" || r.Start.Interface != r.End.Interface || r.End.InterfaceTX < r.Start.InterfaceTX || r.ElapsedSeconds <= 0 {
		return false, "resource source/counter invalid"
	}
	seen := map[string]bool{}
	for _, s := range d.Samples {
		if s.Proposer != id || s.Vertex == "" || seen[s.Vertex] || s.Hash == "" || s.PayloadBytes != n.PayloadBytes || s.SerializedBytes < s.PayloadBytes+directpayload.FramingBytes || s.NonPayloadBytes != s.SerializedBytes-s.PayloadBytes || s.StartUnixNS < d.WindowStart || s.StartUnixNS >= d.WindowEnd {
			return false, "invalid or duplicate direct vertex sample"
		}
		if s.LatencyMS != nil && (*s.LatencyMS < 0 || (s.CompletedIn != "main" && s.CompletedIn != "followup")) {
			return false, "invalid direct vertex completion"
		}
		seen[s.Vertex] = true
	}
	summary := directpayload.Summarize(d.Samples)
	if summary.Started != d.Summary.Started || summary.Completed != d.Summary.Completed || summary.Pending != d.Summary.Pending {
		return false, "direct sample count mismatch"
	}
	return true, ""
}

func collectLocalDirectPayload(ids []int, dir string, deadline time.Time, n node.NodeConfig) error {
	if err := awaitPayloads(ids, dir, deadline, func(ctx context.Context, id int) (bool, string) {
		var d directpayload.Output
		var r node.ResourceOutput
		if err := serialize.ReadJsonFromFile(filepath.Join(dir, fmt.Sprintf("direct-payload-%d.json", id)), &d); err != nil {
			return false, err.Error()
		}
		if err := serialize.ReadJsonFromFile(filepath.Join(dir, fmt.Sprintf("resources-%d.json", id)), &r); err != nil {
			return false, err.Error()
		}
		return directPayloadValid(id, n, &d, &r)
	}); err != nil {
		return err
	}
	return aggregateDirectPayloadFiles(ids, dir)
}

func pollRemoteDirectPayload(ctx context.Context, ctrl controlSender, address, dir string, id int, n node.NodeConfig) (bool, string) {
	ctx, cancel := context.WithTimeout(ctx, payloadPollTimeout)
	defer cancel()
	reply := make(chan []byte, 1)
	if err := ctrl.SendSyncContext(ctx, address, node.CTRL_GET_DIRECT_PAYLOAD, nil, reply); err != nil {
		return false, err.Error()
	}
	var b []byte
	select {
	case b = <-reply:
	case <-ctx.Done():
		return false, ctx.Err().Error()
	}
	var out node.PayloadResponse
	if err := serialize.Deserialize(b, &out); err != nil {
		return false, err.Error()
	}
	if !out.Ready {
		return false, "not ready"
	}
	if ok, reason := directPayloadValid(id, n, out.DirectPayload, out.Resources); !ok {
		return false, reason
	}
	if err := writeAtomicJSON(filepath.Join(dir, fmt.Sprintf("direct-payload-%d.json", id)), out.DirectPayload); err != nil {
		return false, err.Error()
	}
	if err := writeAtomicJSON(filepath.Join(dir, fmt.Sprintf("resources-%d.json", id)), out.Resources); err != nil {
		return false, err.Error()
	}
	return true, ""
}

func collectRemoteDirectPayload(ctrl *network.Server, instances []Instance, port int, dir string, deadline time.Time, n node.NodeConfig) error {
	ids := make([]int, 0, len(instances))
	byID := map[int]Instance{}
	for _, ins := range instances {
		ids = append(ids, ins.Index)
		byID[ins.Index] = ins
	}
	if err := awaitPayloads(ids, dir, deadline, func(ctx context.Context, id int) (bool, string) {
		return pollRemoteDirectPayload(ctx, ctrl, net.JoinHostPort(byID[id].PublicIP, strconv.Itoa(port)), dir, id, n)
	}); err != nil {
		return err
	}
	return aggregateDirectPayloadFiles(ids, dir)
}

// Pool proposer samples before computing percentiles.
func aggregateDirectPayloadFiles(ids []int, dir string) error {
	samples := []directpayload.Sample{}
	leaders := []directpayload.Sample{}
	others := []directpayload.Sample{}
	var first directpayload.Output
	var committed int
	var payloadBytes int64
	var payloadRate, vertexRate, viewRate float64
	seen := map[string]bool{}
	for i, id := range ids {
		var d directpayload.Output
		if err := serialize.ReadJsonFromFile(filepath.Join(dir, fmt.Sprintf("direct-payload-%d.json", id)), &d); err != nil {
			return err
		}
		if i == 0 {
			first = d
		} else if d.PayloadBytes != first.PayloadBytes || d.PayloadSeed != first.PayloadSeed || d.DurationSeconds != first.DurationSeconds {
			return fmt.Errorf("inconsistent direct payload aggregate configuration")
		}
		for _, s := range d.Samples {
			key := fmt.Sprintf("%d/%s", s.Proposer, s.Vertex)
			if seen[key] {
				return fmt.Errorf("duplicate direct proposer sample %s", key)
			}
			seen[key] = true
			samples = append(samples, s)
			if s.Leader {
				leaders = append(leaders, s)
			} else {
				others = append(others, s)
			}
		}
		committed += d.UniqueCommittedVertices
		payloadBytes += d.UniqueCommittedPayloadBytes
		payloadRate += d.CommittedPayloadBytesPerSecond
		vertexRate += d.StartedVerticesPerSecond
		viewRate += d.StartedViewsPerSecond
	}
	if len(ids) == 0 {
		return fmt.Errorf("no direct payload outputs")
	}
	summary := directpayload.Summarize(samples)
	return writeAtomicJSON(filepath.Join(dir, "avg_output.out"), map[string]any{
		"schema_version": 1, "workload_mode": "direct_payload", "worker_state": "disabled", "node_count": len(ids),
		"proposal_framing_bytes": first.ProposalFramingBytes, "payload_bytes": first.PayloadBytes, "payload_seed": first.PayloadSeed, "duration_seconds": first.DurationSeconds, "definition": first.Definition,
		"throughput_txs_s": nil, "avg_e2e_latency_ms": nil, "avg_consensus_latency_ms": summary.MeanMS,
		"broadcast_to_graph_commit": summary, "leader": directpayload.Summarize(leaders), "nonleader": directpayload.Summarize(others),
		"unique_committed_vertices_main": committed, "unique_committed_payload_bytes_main": payloadBytes,
		"committed_payload_bytes_per_second": payloadRate, "started_vertices_per_second": vertexRate, "mean_proposer_started_views_per_second": viewRate / float64(len(ids)),
	})
}
