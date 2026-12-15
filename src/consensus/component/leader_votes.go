package component

// LeaderVotes indexes validated votes under the graph lock.
type LeaderVotes struct {
	committee int
	byTarget  map[leaderVoteKey]*leaderVoteSources
}

type leaderVoteKey struct {
	round  int
	target string
}

type leaderVoteSources struct {
	// Every source word has an ordinary word and a fast word, in that order.
	words  []uint64
	counts LeaderVoteCounts
}

type LeaderVoteCounts struct {
	Ordinary  int
	Fast      int
	Effective int
}

// Ordinary and fast votes from the same source count once.
type LeaderVoteChange struct {
	Added          bool
	EffectiveAdded bool
	Counts         LeaderVoteCounts
}

func NewLeaderVotes(committee int) LeaderVotes {
	return LeaderVotes{committee: committee, byTarget: make(map[leaderVoteKey]*leaderVoteSources)}
}

func (v *LeaderVotes) RecordOrdinary(round int, target string, source int) LeaderVoteChange {
	return v.record(round, target, source, false)
}

func (v *LeaderVotes) RecordFast(round int, target string, source int) LeaderVoteChange {
	return v.record(round, target, source, true)
}

func (v *LeaderVotes) record(round int, target string, source int, fast bool) LeaderVoteChange {
	if round < 2 || target == "" || source < 0 || source >= v.committee {
		return LeaderVoteChange{}
	}
	key := leaderVoteKey{round: round, target: target}
	sources := v.byTarget[key]
	if sources == nil {
		sources = &leaderVoteSources{words: make([]uint64, 2*((v.committee-1)/64+1))}
		v.byTarget[key] = sources
	}
	word := 2 * (source / 64)
	bit := uint64(1) << (source % 64)
	own, other := word, word+1
	if fast {
		own, other = other, own
	}
	if sources.words[own]&bit != 0 {
		return LeaderVoteChange{Counts: sources.counts}
	}
	sources.words[own] |= bit
	if fast {
		sources.counts.Fast++
	} else {
		sources.counts.Ordinary++
	}
	addedEffective := sources.words[other]&bit == 0
	if addedEffective {
		sources.counts.Effective++
	}
	return LeaderVoteChange{Added: true, EffectiveAdded: addedEffective, Counts: sources.counts}
}

func (v *LeaderVotes) Counts(round int, target string) LeaderVoteCounts {
	if sources := v.byTarget[leaderVoteKey{round: round, target: target}]; sources != nil {
		return sources.counts
	}
	return LeaderVoteCounts{}
}

func (v *LeaderVotes) HasOrdinary(round int, target string, source int) bool {
	sources := v.byTarget[leaderVoteKey{round: round, target: target}]
	if sources == nil || source < 0 || source >= v.committee {
		return false
	}
	return sources.words[2*(source/64)]&(uint64(1)<<(source%64)) != 0
}

// LowSourceBits reports the first 64 sources only.
func (v *LeaderVotes) LowSourceBits(round int, target string) (ordinary, fast uint64) {
	if sources := v.byTarget[leaderVoteKey{round: round, target: target}]; sources != nil {
		return sources.words[0], sources.words[1]
	}
	return 0, 0
}
