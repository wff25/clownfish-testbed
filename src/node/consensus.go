package node

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"clownfish/src/consensus/component"
	angelfish "clownfish/src/consensus/consensus/Angelfish"
	bullshark "clownfish/src/consensus/consensus/Bullshark"
	clownfish "clownfish/src/consensus/consensus/Clownfish"
	multileaderclownfish "clownfish/src/consensus/consensus/MultiLeaderClownfish"
	multileadersailfish "clownfish/src/consensus/consensus/MultiLeaderSailfish"
	sailfish "clownfish/src/consensus/consensus/Sailfish"
)

func isOrdinaryClownfish(protocol string) bool {
	return protocol == "clownfish" || protocol == "clownfish_balance"
}

func (n *Node) consensusLeaderSelectionMode() string {
	return n.config.EffectiveLeaderSelectionMode()
}

func (n *Node) initializeAngelfishArrivalGate() {
	if !n.config.IsAngelfishConsensus() || n.proposalRuntime == nil {
		return
	}
	controller, ok := n.proposalRuntime.(component.AngelfishActiveProposerController)
	if !ok {
		return
	}
	const initialView = 1
	const activeProposerLookahead = 1
	active := angelfish.AngelfishActiveProposersForView(
		initialView+activeProposerLookahead,
		n.config.N,
		n.consensusLeaderSelectionMode(),
	)
	controller.SetAngelfishActiveProposers(initialView, active)
}

// SetStartTime schedules an immediate start when t is zero.
func (n *Node) SetStartTime(t int64) {
	n.config.StartTime = t
}

// StartConsensus requires initialized keys, storage and networking.
func (n *Node) StartConsensus() {
	if n.crashed {
		if n.config.LogLevel > 1 {
			n.log.Println("[INFO] Ignoring consensus start on crashed/silent node")
		}
		return
	}
	if err := n.config.ValidateDataEdgePolicy(); err != nil {
		n.log.Println("[ERROR]", err)
		panic(err)
	}
	if n.config.IsAngelfishConsensus() {
		if n.thressign == nil || n.thressign.Method == nil || !strings.EqualFold(n.thressign.Method.Name(), "tbls") {
			err := errors.New("Angelfish CBC requires a tbls threshold signer")
			n.log.Println("[ERROR]", err)
			panic(err)
		}
		if n.supportSign == nil || n.supportSign.Method == nil || !strings.EqualFold(n.supportSign.Method.Name(), "aggregate_bls") {
			err := errors.New("Angelfish VC/CVC requires a separate aggregate_bls support signer")
			n.log.Println("[ERROR]", err)
			panic(err)
		}
	}

	if n.config.StartTime > 0 {
		if n.config.LogLevel > 2 {
			n.log.Println("[INFO] Waiting until start time:", time.Unix(0, n.config.StartTime))
		}
		time.Sleep(time.Until(time.Unix(0, n.config.StartTime)))
	}

	if n.config.LogLevel > 2 {
		n.log.Println("[INFO] Starting worker proposal runtime")
	}
	if n.proposalRuntime != nil {
		n.initializeAngelfishArrivalGate()
		n.proposalRuntime.Start()
	}

	if n.config.LogLevel > 2 {
		n.log.Println("[INFO] Starting consensus protocol:", n.config.Consensus)
	}
	switch n.config.Consensus {
	case "angelfish":
		angelfish.NewAngelfish(n.config.N, n.config.F, time.Duration(n.config.Timeout)*time.Millisecond,
			component.NewNetwork(n.networkBase), n.database, n.proposalRuntime, n.thressign, n.supportSign,
			n.log, n.config.LogLevel).
			SetLeaderSelectionMode(n.consensusLeaderSelectionMode()).
			SetUniformTimeout(n.config.UniformTimeout).
			Start()

	case "sailfish":
		protocol := sailfish.NewSailfish(n.config.N, n.config.F, time.Duration(n.config.Timeout)*time.Millisecond,
			component.NewNetwork(n.networkBase), n.database, n.proposalRuntime, n.thressign,
			n.log, n.config.LogLevel).
			SetLeaderSelectionMode(n.consensusLeaderSelectionMode()).
			SetCensorship(n.config.Censorship).
			SetUniformTimeout(n.config.UniformTimeout)
		protocol.SetFetchRetry(n.config.EffectivePrimaryFetchRetry())
		if n.installConsensusFetchStop(protocol.StopPayloadFetch) {
			protocol.Start()
		}

	case "multi_sailfish":
		if n.config.MultiLeaderCount <= 0 || n.config.MultiLeaderCount > n.config.N {
			err := fmt.Errorf("invalid node.multiLeaderCount=%d for multi_sailfish: must be in [1,N]", n.config.MultiLeaderCount)
			n.log.Println("[ERROR]", err)
			panic(err)
		}
		multileadersailfish.NewMultiLeaderSailfish(n.config.N, n.config.F, time.Duration(n.config.Timeout)*time.Millisecond,
			component.NewNetwork(n.networkBase), n.database, n.proposalRuntime, n.thressign,
			n.log, n.config.LogLevel).
			SetLeaderSelectionMode(n.consensusLeaderSelectionMode()).
			SetMultiLeaderCount(n.config.MultiLeaderCount).
			SetUniformTimeout(n.config.UniformTimeout).
			Start()

	case "clownfish", "clownfish_tc", "clownfish_balance":
		protocol := clownfish.NewClownfish(n.config.N, n.config.F, time.Duration(n.config.Timeout)*time.Millisecond,
			component.NewNetwork(n.networkBase), n.database, n.proposalRuntime, n.thressign,
			n.log, n.config.LogLevel).
			SetBalancedBroadcast(n.config.Consensus == "clownfish_balance").
			SetLeaderSelectionMode(n.consensusLeaderSelectionMode()).
			SetCensorship(n.config.Censorship).
			SetRoundSyncMode(n.config.EffectiveRoundSyncMode()).
			SetFastVoteTimeout(time.Duration(n.config.FastVoteTimeout) * time.Millisecond).
			SetTCMode(n.config.Consensus == "clownfish_tc")
		if err := protocol.SetDataEdgePolicy(n.config.EffectiveDataEdgePolicy()); err != nil {
			n.log.Println("[ERROR]", err)
			panic(err)
		}
		protocol.SetFetchRetry(n.config.EffectivePrimaryFetchRetry())

		if n.installConsensusFetchStop(protocol.StopPayloadFetch) {
			protocol.Start()
		}

	case "multi_clownfish":
		if n.config.MultiLeaderCount <= 0 || n.config.MultiLeaderCount > n.config.N {
			err := fmt.Errorf("invalid node.multiLeaderCount=%d for multi_clownfish: must be in [1,N]", n.config.MultiLeaderCount)
			n.log.Println("[ERROR]", err)
			panic(err)
		}
		protocol := multileaderclownfish.NewMultiLeaderClownfish(n.config.N, n.config.F, time.Duration(n.config.Timeout)*time.Millisecond,
			component.NewNetwork(n.networkBase), n.database, n.proposalRuntime, n.thressign,
			n.log, n.config.LogLevel).
			SetLeaderSelectionMode(n.consensusLeaderSelectionMode()).
			SetMultiLeaderCount(n.config.MultiLeaderCount).
			SetBalancedBroadcast(n.config.MultiLeaderMainBalancedBroadcast).
			SetFastVoteTimeout(time.Duration(n.config.FastVoteTimeout) * time.Millisecond)
		protocol.Start()

	case "bullshark":
		bullshark.NewBullshark(n.config.N, n.config.F, time.Duration(n.config.Timeout)*time.Millisecond,
			component.NewNetwork(n.networkBase), n.database, n.proposalRuntime, n.thressign,
			n.log, n.config.LogLevel).
			SetLeaderSelectionMode(n.consensusLeaderSelectionMode()).
			Start()

	default:
		n.log.Println("[ERROR] Unknown consensus protocol:", n.config.Consensus)
		panic(errors.New("unknown consensus protocol"))
	}
}
