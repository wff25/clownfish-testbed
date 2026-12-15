package main

import (
	"fmt"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"clownfish/src/utils/serialize"
	"clownfish/src/worker"
)

type AvgOutput struct {
	AvgCommitted          float64 `json:"avg_committed"`
	ThroughputTPS         float64 `json:"throughput_txs_s"`
	AvgE2ELatencyMs       float64 `json:"avg_e2e_latency_ms"`
	AvgConsensusLatencyMs float64 `json:"avg_consensus_latency_ms"`
}

func countUniqueCommittedTransactions(outputs []worker.WorkerOutput) int {
	merged := make(map[int][]worker.TxInterval)
	for _, output := range outputs {
		for creatorID, ranges := range output.CommittedTxRanges {
			merged[creatorID] = append(merged[creatorID], ranges...)
		}
	}

	total := 0
	for _, ranges := range merged {
		if len(ranges) == 0 {
			continue
		}
		normalizeTxIntervals(ranges)
		start, end := ranges[0].Start, ranges[0].End
		for _, interval := range ranges[1:] {
			if interval.Start <= end {
				if interval.End > end {
					end = interval.End
				}
				continue
			}
			total += end - start
			start, end = interval.Start, interval.End
		}
		total += end - start
	}
	return total
}

func normalizeTxIntervals(intervals []worker.TxInterval) {
	sort.Slice(intervals, func(i, j int) bool {
		if intervals[i].Start == intervals[j].Start {
			return intervals[i].End < intervals[j].End
		}
		return intervals[i].Start < intervals[j].Start
	})
}

func readWorkerOutputsFromDirSkipping(outputDir string, skipNodeIDs map[int]bool) ([]worker.WorkerOutput, error) {
	outputFiles, err := filepath.Glob(filepath.Join(outputDir, "output-*.out"))
	if err != nil {
		return nil, fmt.Errorf("failed to list raw worker outputs: %w", err)
	}
	if len(outputFiles) == 0 {
		return nil, fmt.Errorf("no raw worker outputs found in %s", outputDir)
	}
	sort.Slice(outputFiles, func(i, j int) bool {
		return workerOutputFileIndex(outputFiles[i]) < workerOutputFileIndex(outputFiles[j])
	})
	outputs := make([]worker.WorkerOutput, 0, len(outputFiles))
	for _, outputFile := range outputFiles {
		if skipNodeIDs[workerOutputFileIndex(outputFile)] {
			continue
		}
		var output worker.WorkerOutput
		if err := serialize.ReadJsonFromFile(outputFile, &output); err != nil {
			return nil, fmt.Errorf("failed to read raw worker output %s: %w", outputFile, err)
		}
		outputs = append(outputs, output)
	}
	if len(outputs) == 0 {
		return nil, fmt.Errorf("no non-crashed raw worker outputs found in %s", outputDir)
	}
	return outputs, nil
}

func workerOutputFileIndex(outputFile string) int {
	name := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(outputFile), "output-"), ".out")
	idx, err := strconv.Atoi(name)
	if err != nil {
		return 1 << 30
	}
	return idx
}

func aggregateWorkerOutputs(outputs []worker.WorkerOutput) AvgOutput {
	if len(outputs) == 0 {
		return AvgOutput{}
	}

	avg := AvgOutput{}
	var committedSamples int
	var totalLatency float64
	var vertexConsensusLatencySamples int
	var totalVertexConsensusLatency float64
	var effectiveTimeUsed float64
	for _, output := range outputs {
		timeUsedSeconds := output.TimeUsed.Seconds()
		avg.AvgCommitted += float64(output.CommittedNum)
		if timeUsedSeconds > effectiveTimeUsed {
			effectiveTimeUsed = timeUsedSeconds
		}
		committedSamples += output.CommittedNum
		totalLatency += output.TotalLatency
		vertexConsensusLatencySamples += output.VertexConsensusLatencyCount
		totalVertexConsensusLatency += output.TotalVertexConsensusLatency
	}
	avg.AvgCommitted /= float64(len(outputs))

	committedUnique := countUniqueCommittedTransactions(outputs)
	if effectiveTimeUsed > 0 {
		avg.ThroughputTPS = float64(committedUnique) / effectiveTimeUsed
	}
	if committedSamples > 0 {
		avg.AvgE2ELatencyMs = totalLatency / float64(committedSamples) / 1e6
	}
	if vertexConsensusLatencySamples > 0 {
		avg.AvgConsensusLatencyMs = totalVertexConsensusLatency / float64(vertexConsensusLatencySamples) / 1e6
	}
	return avg
}

func aggregateAndValidateWorkerOutputs(outputs []worker.WorkerOutput) (AvgOutput, error) {
	for i, output := range outputs {
		if output.MetricsSchemaVersion != worker.WorkerOutputMetricsSchemaVersion {
			return AvgOutput{}, fmt.Errorf("node %d output metrics schema version mismatch: got %d want %d", i, output.MetricsSchemaVersion, worker.WorkerOutputMetricsSchemaVersion)
		}
		if output.CommittedNum > 0 && output.TotalLatency <= 0 {
			return AvgOutput{}, fmt.Errorf("node %d has %d committed transactions but no aggregate latency", i, output.CommittedNum)
		}
		if output.CommittedNum > 0 && output.VertexConsensusLatencyCount == 0 {
			return AvgOutput{}, fmt.Errorf("node %d has %d committed transactions but no vertex consensus latency samples", i, output.CommittedNum)
		}
		if output.VertexConsensusLatencyCount > 0 && output.TotalVertexConsensusLatency <= 0 {
			return AvgOutput{}, fmt.Errorf("node %d has %d vertex consensus latency samples but no aggregate latency", i, output.VertexConsensusLatencyCount)
		}
	}
	return aggregateWorkerOutputs(outputs), nil
}
