// Package directpayload supplies application bytes directly to the primary.
package directpayload

import (
	"clownfish/src/worker"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

const FramingBytes = 24

var frameMagic = [8]byte{'D', 'I', 'R', 'P', 'A', 'Y', '0', '1'}

const Seed = 4272026
const Followup = 10 * time.Second

type Config struct {
	NodeID       int
	PayloadBytes int
	WarmupViews  int
	Duration     time.Duration
	OutputDir    string
	WindowHook   func(int64, int64)
}

type Sample struct {
	Vertex          string   `json:"vertex"`
	Hash            string   `json:"hash"`
	View            int      `json:"view"`
	Proposer        int      `json:"proposer"`
	Leader          bool     `json:"leader"`
	StartUnixNS     int64    `json:"broadcast_unix_ns"`
	SerializedBytes int      `json:"serialized_vertex_bytes"`
	PayloadBytes    int      `json:"payload_bytes"`
	NonPayloadBytes int      `json:"metadata_and_framing_bytes"`
	LatencyMS       *float64 `json:"broadcast_to_graph_commit_ms"`
	CompletedIn     string   `json:"completed_in,omitempty"`
	start           time.Time
}

type Distribution struct {
	Started           int      `json:"started"`
	Completed         int      `json:"completed"`
	Pending           int      `json:"pending"`
	Completion        float64  `json:"completion"`
	MainCompleted     int      `json:"main_completed"`
	FollowupCompleted int      `json:"followup_completed"`
	MeanMS            *float64 `json:"mean_ms"`
	P50MS             *float64 `json:"p50_ms"`
	P90MS             *float64 `json:"p90_ms"`
	P95MS             *float64 `json:"p95_ms"`
}

type Output struct {
	ProposalFramingBytes           int          `json:"proposal_framing_bytes"`
	SchemaVersion                  int          `json:"schema_version"`
	WorkloadMode                   string       `json:"workload_mode"`
	NodeID                         int          `json:"node_id"`
	Ready                          bool         `json:"ready"`
	MainFrozen                     bool         `json:"main_frozen"`
	PayloadBytes                   int          `json:"payload_bytes"`
	PayloadSeed                    int64        `json:"payload_seed"`
	WorkerState                    string       `json:"worker_state"`
	E2EMS                          *float64     `json:"mean_e2e_ms"`
	ThroughputTPS                  *float64     `json:"throughput_tps"`
	Definition                     string       `json:"definition"`
	WindowStart                    int64        `json:"window_start_unix_ns"`
	WindowEnd                      int64        `json:"window_end_unix_ns"`
	FollowupEnd                    int64        `json:"followup_end_unix_ns"`
	WarmupCommittedViews           int          `json:"warmup_committed_views"`
	DurationSeconds                float64      `json:"duration_seconds"`
	Summary                        Distribution `json:"broadcast_to_graph_commit"`
	Leader                         Distribution `json:"leader"`
	Nonleader                      Distribution `json:"nonleader"`
	Samples                        []Sample     `json:"samples"`
	StartedVerticesPerSecond       float64      `json:"started_vertices_per_second"`
	StartedViewsPerSecond          float64      `json:"started_views_per_second"`
	UniqueCommittedVertices        int          `json:"unique_committed_vertices_main"`
	UniqueCommittedPayloadBytes    int64        `json:"unique_committed_payload_bytes_main"`
	CommittedPayloadBytesPerSecond float64      `json:"committed_payload_bytes_per_second"`
	Errors                         []string     `json:"errors"`
}

type Runtime struct {
	mu                      sync.Mutex
	cfg                     Config
	counter                 uint64
	start, end, followupEnd time.Time
	warmup                  map[int]bool
	committed               map[string]bool
	samples                 map[string]*Sample
	out                     Output
	timers                  []*time.Timer
	stopped                 bool
}

func New(c Config) *Runtime {
	return &Runtime{cfg: c, warmup: map[int]bool{}, committed: map[string]bool{}, samples: map[string]*Sample{}, out: Output{ProposalFramingBytes: FramingBytes, SchemaVersion: 1, WorkloadMode: "direct_payload", NodeID: c.NodeID, PayloadBytes: c.PayloadBytes, PayloadSeed: Seed, WorkerState: "disabled", DurationSeconds: c.Duration.Seconds(), Definition: "All local proposer vertices whose broadcast primitive entry is in [main start, main end); first local graph commit before followup end. Same-process monotonic duration, before serialization/encoding/queueing through graph decision, excluding callback scheduling and DB loading."}}
}

func (r *Runtime) Start() {}
func (r *Runtime) Stop() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stopped = true
	for _, t := range r.timers {
		t.Stop()
	}
}

func (r *Runtime) OutputChan() <-chan *worker.WorkerOutput { return nil }
func (r *Runtime) Generate() []byte {
	r.mu.Lock()
	seq := r.counter
	r.counter++
	r.mu.Unlock()
	// CBC carries the complete payload.
	body := make([]byte, FramingBytes+r.cfg.PayloadBytes)
	copy(body[:8], frameMagic[:])
	binary.BigEndian.PutUint64(body[8:16], uint64(r.cfg.NodeID))
	binary.BigEndian.PutUint64(body[16:24], seq)
	var key [32]byte
	binary.BigEndian.PutUint64(key[0:8], uint64(Seed))
	binary.BigEndian.PutUint64(key[8:16], uint64(r.cfg.NodeID))
	binary.BigEndian.PutUint64(key[16:24], seq)
	for off := FramingBytes; off < len(body); off += 32 {
		binary.BigEndian.PutUint64(key[24:32], uint64((off-FramingBytes)/32))
		h := sha256.Sum256(key[:])
		copy(body[off:], h[:])
	}
	return body
}

func (r *Runtime) GenerateExcept(int, int, [][]byte) []byte { return r.Generate() }
func (r *Runtime) Validate(b []byte) error {
	if len(b) != FramingBytes+r.cfg.PayloadBytes {
		return fmt.Errorf("direct payload size: got %d want %d", len(b), FramingBytes+r.cfg.PayloadBytes)
	}
	if string(b[:8]) != string(frameMagic[:]) {
		return fmt.Errorf("invalid direct payload framing")
	}
	return nil
}

func (r *Runtime) ObserveProposal([]byte)     {}
func (r *Runtime) Commit([]byte)              {}
func (r *Runtime) CommitWithInfo([]byte, int) {}
func (r *Runtime) BroadcastStarted(protocol, vertex string, view, proposer int, leader bool, at time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stopped || r.start.IsZero() || at.Before(r.start) || !at.Before(r.end) || proposer != r.cfg.NodeID {
		return
	}
	if _, ok := r.samples[vertex]; ok {
		return
	}
	r.samples[vertex] = &Sample{Vertex: vertex, View: view, Proposer: proposer, Leader: leader, StartUnixNS: at.UnixNano(), start: at, PayloadBytes: r.cfg.PayloadBytes}
}

func (r *Runtime) VertexSerialized(vertex string, hash []byte, size, payload int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if s := r.samples[vertex]; s != nil {
		s.Hash = hex.EncodeToString(hash)
		s.SerializedBytes = size
		s.NonPayloadBytes = size - r.cfg.PayloadBytes
		if payload != FramingBytes+r.cfg.PayloadBytes {
			r.out.Errors = append(r.out.Errors, "payload length mismatch: "+vertex)
		}
	}
}

func (r *Runtime) beginLocked(at time.Time) {
	r.start = at
	r.end = at.Add(r.cfg.Duration)
	r.followupEnd = r.end.Add(Followup)
	r.out.WindowStart = r.start.UnixNano()
	r.out.WindowEnd = r.end.UnixNano()
	r.out.FollowupEnd = r.followupEnd.UnixNano()
	r.out.WarmupCommittedViews = len(r.warmup)
	if r.cfg.WindowHook != nil {
		go r.cfg.WindowHook(r.out.WindowStart, r.out.WindowEnd)
	}
	r.timers = append(r.timers, time.AfterFunc(time.Until(r.end), func() { r.mu.Lock(); r.out.MainFrozen = true; r.mu.Unlock() }))
	r.timers = append(r.timers, time.AfterFunc(time.Until(r.followupEnd), r.finish))
}

func (r *Runtime) GraphCommitted(vertex string, hash []byte, view, proposer int, at time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stopped || r.out.Ready || r.committed[vertex] {
		return
	}
	r.committed[vertex] = true
	if r.start.IsZero() {
		r.warmup[view] = true
		if len(r.warmup) >= r.cfg.WarmupViews {
			r.beginLocked(at)
		}
	}
	if proposer == r.cfg.NodeID && !at.Before(r.start) && at.Before(r.end) {
		r.out.UniqueCommittedVertices++
		r.out.UniqueCommittedPayloadBytes += int64(r.cfg.PayloadBytes)
	}
	s := r.samples[vertex]
	if s == nil || s.LatencyMS != nil || at.Before(s.start) || !at.Before(r.followupEnd) {
		return
	}
	if s.Hash != "" && s.Hash != hex.EncodeToString(hash) {
		r.out.Errors = append(r.out.Errors, "committed hash mismatch: "+vertex)
		return
	}
	ms := float64(at.Sub(s.start)) / float64(time.Millisecond)
	s.LatencyMS = &ms
	s.CompletedIn = "followup"
	if at.Before(r.end) {
		s.CompletedIn = "main"
	}
}

func Summarize(samples []Sample) Distribution {
	d := Distribution{Started: len(samples)}
	values := []float64{}
	for _, s := range samples {
		if s.LatencyMS != nil {
			values = append(values, *s.LatencyMS)
			if s.CompletedIn == "main" {
				d.MainCompleted++
			} else {
				d.FollowupCompleted++
			}
		}
	}
	d.Completed = len(values)
	d.Pending = d.Started - d.Completed
	if d.Started > 0 {
		d.Completion = float64(d.Completed) / float64(d.Started)
	}
	if len(values) > 0 {
		sort.Float64s(values)
		sum := 0.0
		for _, v := range values {
			sum += v
		}
		mean := sum / float64(len(values))
		d.MeanMS = &mean
		percentile := func(p float64) *float64 { v := values[max(0, int(math.Ceil(p*float64(len(values))))-1)]; return &v }
		d.P50MS = percentile(.5)
		d.P90MS = percentile(.9)
		d.P95MS = percentile(.95)
	}
	return d
}

func (r *Runtime) snapshotLocked() Output {
	out := r.out
	out.Errors = append([]string(nil), out.Errors...)
	out.Samples = make([]Sample, 0, len(r.samples))
	leaders := []Sample{}
	others := []Sample{}
	views := map[int]bool{}
	for _, s := range r.samples {
		copySample := *s
		if s.LatencyMS != nil {
			v := *s.LatencyMS
			copySample.LatencyMS = &v
		}
		out.Samples = append(out.Samples, copySample)
		views[s.View] = true
		if s.Leader {
			leaders = append(leaders, copySample)
		} else {
			others = append(others, copySample)
		}
	}
	sort.Slice(out.Samples, func(i, j int) bool { return out.Samples[i].Vertex < out.Samples[j].Vertex })
	out.Summary = Summarize(out.Samples)
	out.Leader = Summarize(leaders)
	out.Nonleader = Summarize(others)
	if r.cfg.Duration > 0 {
		out.StartedVerticesPerSecond = float64(len(out.Samples)) / r.cfg.Duration.Seconds()
		out.StartedViewsPerSecond = float64(len(views)) / r.cfg.Duration.Seconds()
		out.CommittedPayloadBytesPerSecond = float64(out.UniqueCommittedPayloadBytes) / r.cfg.Duration.Seconds()
	}
	return out
}

func (r *Runtime) DirectPayloadOutput() *Output {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := r.snapshotLocked()
	return &out
}

func (r *Runtime) finish() {
	r.mu.Lock()
	if r.stopped {
		r.mu.Unlock()
		return
	}
	r.out.MainFrozen = true
	r.out.Ready = true
	out := r.snapshotLocked()
	r.mu.Unlock()
	if r.cfg.OutputDir != "" {
		if err := os.MkdirAll(r.cfg.OutputDir, 0755); err == nil {
			b, err := json.MarshalIndent(out, "", "  ")
			if err == nil {
				p := filepath.Join(r.cfg.OutputDir, fmt.Sprintf("direct-payload-%d.json", r.cfg.NodeID))
				if err = os.WriteFile(p+".tmp", b, 0644); err == nil {
					err = os.Rename(p+".tmp", p)
				}
			}
			if err != nil {
				r.mu.Lock()
				r.out.Errors = append(r.out.Errors, err.Error())
				r.mu.Unlock()
			}
		}
	}
}
