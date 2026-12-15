package node

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"clownfish/src/directpayload"
)

type ResourceSnapshot struct {
	AtNS        int64    `json:"at_unix_ns"`
	FinishedNS  int64    `json:"finished_unix_ns"`
	PrimarySent int64    `json:"primary_successful_rpc_payload_sent_bytes"`
	WorkerSent  int64    `json:"worker_successful_rpc_payload_sent_bytes"`
	CPUSeconds  float64  `json:"process_user_system_cpu_seconds"`
	Interface   string   `json:"default_interface"`
	InterfaceTX int64    `json:"interface_tx_bytes"`
	Errors      []string `json:"errors,omitempty"`
}

type ResourceOutput struct {
	WorkerState    string           `json:"worker_state,omitempty"`
	SchemaVersion  int              `json:"schema_version"`
	Ready          bool             `json:"ready"`
	WindowStart    int64            `json:"requested_start_unix_ns"`
	WindowEnd      int64            `json:"requested_end_unix_ns"`
	Start          ResourceSnapshot `json:"start"`
	End            ResourceSnapshot `json:"end"`
	ElapsedSeconds float64          `json:"elapsed_seconds"`
	AverageVCPUs   float64          `json:"average_vcpus"`
	PrimaryMbps    float64          `json:"primary_application_sent_mbps"`
	WorkerMbps     float64          `json:"worker_application_sent_mbps"`
	TotalMbps      float64          `json:"total_application_sent_mbps"`
	InterfaceMbps  float64          `json:"interface_tx_mbps"`
	Source         string           `json:"cpu_source"`
	Scope          string           `json:"network_scope"`
}

type PayloadResponse struct {
	DirectPayload *directpayload.Output `json:"direct_payload,omitempty"`
	SchemaVersion int                   `json:"schema_version"`
	Ready         bool                  `json:"ready"`
	Resources     *ResourceOutput       `json:"resources"`
}

type resourceObserver struct {
	mu     sync.Mutex
	output *ResourceOutput
}

func (n *Node) sampleResources() ResourceSnapshot {
	s := ResourceSnapshot{AtNS: time.Now().UnixNano()}
	if n.p2pServer != nil {
		d := n.p2pServer.GetDataCollect()
		s.PrimarySent = int64(d.TrafficClientSent + d.TrafficServerSent)
	}
	if n.workerServer != nil {
		d := n.workerServer.GetDataCollect()
		s.WorkerSent = int64(d.TrafficClientSent + d.TrafficServerSent)
	}
	var usage syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &usage); err != nil {
		s.Errors = append(s.Errors, err.Error())
	} else {
		s.CPUSeconds = float64(usage.Utime.Sec+usage.Stime.Sec) + float64(usage.Utime.Usec+usage.Stime.Usec)/1e6
	}
	routes, err := os.ReadFile("/proc/net/route")
	if err != nil {
		s.Errors = append(s.Errors, err.Error())
	} else {
		for _, line := range strings.Split(string(routes), "\n") {
			f := strings.Fields(line)
			if len(f) > 3 && f[1] == "00000000" {
				s.Interface = f[0]
				break
			}
		}
		if s.Interface == "" {
			s.Errors = append(s.Errors, "no default IPv4 interface")
		} else {
			b, e := os.ReadFile(filepath.Join("/sys/class/net", s.Interface, "statistics/tx_bytes"))
			if e != nil {
				s.Errors = append(s.Errors, e.Error())
			} else {
				s.InterfaceTX, e = strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
				if e != nil {
					s.Errors = append(s.Errors, e.Error())
				}
			}
		}
	}
	s.FinishedNS = time.Now().UnixNano()
	return s
}

// Run this callback outside protocol and worker locks.
func (n *Node) observeResourceWindow(start, end int64) {
	first := n.sampleResources()
	timer := time.NewTimer(max(time.Until(time.Unix(0, end)), 0))
	defer timer.Stop()
	<-timer.C
	for remaining := time.Until(time.Unix(0, end)); remaining > 0; remaining = time.Until(time.Unix(0, end)) {
		time.Sleep(remaining)
	}
	last := n.sampleResources()
	elapsed := float64(last.AtNS-first.AtNS) / 1e9
	out := &ResourceOutput{SchemaVersion: 1, Ready: true, WindowStart: start, WindowEnd: end, Start: first, End: last, ElapsedSeconds: elapsed, Source: "getrusage(RUSAGE_SELF): user+system; one process primary+worker", Scope: "application successful RPC client-sent+server-sent; interface TX only, host network includes control/SSH/other host traffic, bridge includes container egress"}
	if elapsed > 0 {
		out.AverageVCPUs = (last.CPUSeconds - first.CPUSeconds) / elapsed
		out.PrimaryMbps = float64(last.PrimarySent-first.PrimarySent) * 8 / elapsed / 1e6
		out.WorkerMbps = float64(last.WorkerSent-first.WorkerSent) * 8 / elapsed / 1e6
		out.TotalMbps = out.PrimaryMbps + out.WorkerMbps
		out.InterfaceMbps = float64(last.InterfaceTX-first.InterfaceTX) * 8 / elapsed / 1e6
	}
	if n.config.DirectPayload() {
		out.WorkerState = "disabled"
		out.Source = "getrusage(RUSAGE_SELF): user+system; primary process, worker disabled"
	}
	n.publishResources(out)
}

func (n *Node) publishResources(out *ResourceOutput) {
	n.suppResources.mu.Lock()
	n.suppResources.output = out
	n.suppResources.mu.Unlock()
	if n.workerConfig.OutputDir != "" {
		if err := writeResourceJSON(filepath.Join(n.workerConfig.OutputDir, "resources-"+n.name+".json"), out); err != nil {
			n.log.Printf("payload resources write: %v", err)
		}
	}
}

func writeResourceJSON(path string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if err = os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	if err = os.WriteFile(path+".tmp", b, 0644); err != nil {
		return err
	}
	return os.Rename(path+".tmp", path)
}

func (n *Node) payloadOutput() PayloadResponse {
	out := PayloadResponse{SchemaVersion: 1}
	n.suppResources.mu.Lock()
	if n.suppResources.output != nil {
		copyResources := *n.suppResources.output
		out.Resources = &copyResources
	}
	n.suppResources.mu.Unlock()
	if direct, ok := n.proposalRuntime.(interface{ DirectPayloadOutput() *directpayload.Output }); ok {
		out.DirectPayload = direct.DirectPayloadOutput()
		out.Ready = out.DirectPayload.Ready && out.Resources != nil && out.Resources.Ready
	}
	return out
}
