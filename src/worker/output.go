package worker

import (
	"os"
	"path"
	"strconv"
	"time"

	"clownfish/src/utils/serialize"
)

type TxInterval struct {
	Start int `json:"start"`
	End   int `json:"end"`
}

type WorkerOutput struct {
	MetricsSchemaVersion        int                  `json:"metrics_schema_version"`
	TimeUsed                    time.Duration        `json:"time_used"`
	CommittedNum                int                  `json:"committed_num"`
	CommittedTxRanges           map[int][]TxInterval `json:"committed_tx_ranges,omitempty"`
	TotalLatency                float64              `json:"total_latency"`
	VertexConsensusLatencyCount int                  `json:"vertex_consensus_latency_count"`
	TotalVertexConsensusLatency float64              `json:"total_vertex_consensus_latency"`
}

const WorkerOutputMetricsSchemaVersion = 10

func (w *Worker) doOutput() {
	w.outputOnce.Do(func() {
		w.batchLock.Lock()
		timeUsed := w.statsTimeUsedLocked()
		output := &WorkerOutput{
			MetricsSchemaVersion:        WorkerOutputMetricsSchemaVersion,
			TimeUsed:                    timeUsed,
			CommittedNum:                w.commitedNum,
			CommittedTxRanges:           buildCommittedTxRanges(w.committedTx),
			TotalLatency:                w.totalLatency,
			VertexConsensusLatencyCount: w.vertexConsensusLatencyCount,
			TotalVertexConsensusLatency: w.totalVertexConsensusLatency,
		}
		w.batchLock.Unlock()
		for range 100 {
			w.OutputCh <- output
		}

		if w.config.OutputDir != "" {
			if err := os.MkdirAll(w.config.OutputDir, 0755); err != nil {
				if w.logLevel >= 1 {
					w.log.Printf("[Warn] Worker: failed to create output directory: %v", err)
				}
				return
			}
			if err := serialize.WriteJsonToFile(path.Join(w.config.OutputDir, "output-"+strconv.Itoa(w.id)+".out"), output); err != nil && w.logLevel >= 1 {
				w.log.Printf("[Warn] Worker: failed to write output: %v", err)
			}
		}
	})
}
