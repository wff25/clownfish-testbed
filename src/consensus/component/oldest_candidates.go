package component

import (
	"fmt"
	"sort"
)

type OldestCandidate struct {
	Name, Hash    string
	Round, Source int
}

// OldestCandidates requires the graph lock, including during iteration.
type OldestCandidates struct {
	ordered []OldestCandidate
	byName  map[string]OldestCandidate
}

func (c *OldestCandidates) Add(candidate OldestCandidate) error {
	if candidate.Name == "" || candidate.Hash == "" || candidate.Round < 1 || candidate.Source < 0 {
		return fmt.Errorf("invalid oldest candidate %s", candidate.Name)
	}
	if c.byName == nil {
		c.byName = make(map[string]OldestCandidate)
	}
	if old, exists := c.byName[candidate.Name]; exists {
		if old != candidate {
			return fmt.Errorf("conflicting oldest candidate %s", candidate.Name)
		}
		return nil
	}
	i := sort.Search(len(c.ordered), func(i int) bool { return !oldestCandidateLess(c.ordered[i], candidate) })
	c.ordered = append(c.ordered, OldestCandidate{})
	copy(c.ordered[i+1:], c.ordered[i:])
	c.ordered[i] = candidate
	c.byName[candidate.Name] = candidate
	return nil
}

func oldestCandidateLess(a, b OldestCandidate) bool {
	if a.Round != b.Round {
		return a.Round < b.Round
	}
	if a.Source != b.Source {
		return a.Source < b.Source
	}
	if a.Name != b.Name {
		return a.Name < b.Name
	}
	return a.Hash < b.Hash
}

func (c *OldestCandidates) Remove(name string) {
	candidate, exists := c.byName[name]
	if !exists {
		return
	}
	i := sort.Search(len(c.ordered), func(i int) bool { return !oldestCandidateLess(c.ordered[i], candidate) })
	copy(c.ordered[i:], c.ordered[i+1:])
	c.ordered[len(c.ordered)-1] = OldestCandidate{}
	c.ordered = c.ordered[:len(c.ordered)-1]
	delete(c.byName, name)
}

func (c *OldestCandidates) HasThrough(round int) bool {
	return len(c.ordered) > 0 && c.ordered[0].Round <= round
}

func (c *OldestCandidates) Len() int { return len(c.ordered) }

func (c *OldestCandidates) CountThrough(round int) int {
	return sort.Search(len(c.ordered), func(i int) bool { return c.ordered[i].Round > round })
}

// Range restarts at the oldest candidate to include late arrivals.
func (c *OldestCandidates) Range(maxRound int, visit func(OldestCandidate) bool) {
	for _, candidate := range c.ordered {
		if candidate.Round > maxRound || !visit(candidate) {
			return
		}
	}
}

type DataEdgeIdentity struct{ Name, Hash string }

// EdgeSelectionWork excludes admission and authentication.
type EdgeSelectionWork struct {
	Candidates uint64 `json:"candidates"`
	Nodes      uint64 `json:"nodes"`
	Edges      uint64 `json:"edges"`
}
