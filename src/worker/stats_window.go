package worker

import (
	"strings"
	"time"
)

const (
	statsModeTarget = "target"
	statsModeTimed  = "timed"
)

func normalizeStatsMode(mode string) string {
	if strings.EqualFold(mode, statsModeTimed) {
		return statsModeTimed
	}
	return statsModeTarget
}

func statsWarmupRounds(config WorkerConfig) int {
	if config.StatsWarmupRounds < 0 {
		return 0
	}
	return config.StatsWarmupRounds
}

func statsDuration(config WorkerConfig) time.Duration {
	if config.StatsDurationSec <= 0 {
		return 30 * time.Second
	}
	return time.Duration(config.StatsDurationSec) * time.Second
}

func statsViewKey(view int, seen int) int {
	if view >= 0 {
		return view
	}
	return -seen - 1
}

func (w *Worker) normalizedStatsMode() string {
	return normalizeStatsMode(w.config.StatsMode)
}

func (w *Worker) timedStatsEnabled() bool {
	return w.normalizedStatsMode() == statsModeTimed
}

func (w *Worker) maybeStartTimedStatsLocked(view int, commitAtAbs int64, commitAtRel float64) {
	if !w.timedStatsEnabled() || w.statsStarted {
		return
	}
	target := statsWarmupRounds(w.config)
	if target > 0 {
		w.statsWarmupViews[statsViewKey(view, len(w.statsWarmupViews))] = struct{}{}
		if len(w.statsWarmupViews) < target {
			return
		}
	}
	duration := statsDuration(w.config)
	w.statsStarted = true
	w.statsStartUnixNano = commitAtAbs
	w.statsStartRelNano = commitAtRel
	w.statsEndUnixNano = commitAtAbs + duration.Nanoseconds()
	time.AfterFunc(duration, w.doOutput)
}

func (w *Worker) shouldCountCommitLocked(commitAtAbs int64) bool {
	if !w.timedStatsEnabled() {
		return true
	}
	return w.statsStarted && commitAtAbs >= w.statsStartUnixNano && commitAtAbs <= w.statsEndUnixNano
}

func (w *Worker) shouldCountTransactionLocked(txInfo *TransactionInfo, commitAtAbs int64) bool {
	if txInfo == nil {
		return false
	}
	if !w.timedStatsEnabled() {
		return true
	}
	return w.shouldCountCommitLocked(commitAtAbs) && txInfo.ArriveTime >= w.statsStartRelNano
}

func (w *Worker) shouldOutputLocked(commitAtAbs int64) bool {
	if !w.timedStatsEnabled() {
		return w.commitedNum >= w.config.TargetNum
	}
	return w.statsStarted && commitAtAbs >= w.statsEndUnixNano
}

func (w *Worker) statsTimeUsedLocked() time.Duration {
	if w.timedStatsEnabled() && w.statsStarted {
		return time.Duration(w.statsEndUnixNano - w.statsStartUnixNano)
	}
	return time.Since(w.startTime)
}
