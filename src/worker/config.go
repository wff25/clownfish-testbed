package worker

import (
	"time"

	"clownfish/src/utils/serialize"
)

type WorkerConfig struct {
	// Zero selects a 300 ms fetch interval.
	FetchRetryMS int     `json:"fetchRetryMs,omitempty"`
	ArrivalRate  float64 `json:"arrivalRate"` // transactions per second

	ProposeSize int `json:"proposeSize"`

	OutputNum int    `json:"outputNum"`
	TargetNum int    `json:"targetNum"`
	OutputDir string `json:"outputDir"`
	StatsMode string `json:"statsMode"` // target, timed

	StatsWarmupRounds int `json:"statsWarmupRounds"`
	StatsDurationSec  int `json:"statsDurationSec"`

	Seed1 int `json:"seed1"`
	Seed2 int `json:"seed2"`
}

func (c WorkerConfig) EffectiveFetchRetry() time.Duration {
	if c.FetchRetryMS > 0 {
		return time.Duration(c.FetchRetryMS) * time.Millisecond
	}
	return workerBatchFetchTimeout
}

var WorkerConfigDefault = WorkerConfig{
	ArrivalRate: 100.0,

	ProposeSize: 400,

	OutputNum:         1000,
	TargetNum:         2000,
	OutputDir:         "",
	StatsMode:         "target",
	StatsWarmupRounds: 10,
	StatsDurationSec:  30,

	Seed1: 42,
	Seed2: 84,
}

func NewConfig(file string) *WorkerConfig {
	config := &WorkerConfig{}
	if err := serialize.ReadJsonFromFile(file, config); err != nil {
		return nil
	}
	return config
}

func (c *WorkerConfig) Save(file string) error {
	return serialize.WriteJsonToFile(file, c)
}
