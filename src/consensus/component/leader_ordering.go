package component

import (
	"bytes"
	"fmt"
	"sort"
)

type OrderingReference struct {
	Name    string
	Hash    []byte
	Control bool
}

type OrderingVertex struct {
	Name           string
	Round, Source  int
	Hash, Proposal []byte
	References     []OrderingReference
}

type LeaderCommitBatch struct {
	Anchor   string
	Vertices []OrderingVertex
}

type LeaderCommitPlan struct {
	Trigger  string
	Frontier int
	Leaders  []string
	Batches  []LeaderCommitBatch
}

type LeaderCommitState struct {
	Delivered      map[string]bool
	ControlLeaders map[string]bool
	Frontier       int
	Sequence       uint64
	Pending        map[string]bool
	Blocked        map[string]string
}

func NewLeaderCommitState() *LeaderCommitState {
	return &LeaderCommitState{Delivered: map[string]bool{}, ControlLeaders: map[string]bool{}, Pending: map[string]bool{}, Blocked: map[string]string{}}
}

func (s *LeaderCommitState) Request(name string) { s.Pending[name] = true }

// PendingNames sorts triggers by round and name.
func (s *LeaderCommitState) PendingNames(round func(string) int) []string {
	var out []string
	for name := range s.Pending {
		out = append(out, name)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := round(out[i]), round(out[j])
		if a != b {
			return a < b
		}
		return out[i] < out[j]
	})
	return out
}

// Prepare checks pending history before publication.
func (s *LeaderCommitState) Prepare(trigger string, get func(string) (OrderingVertex, error), leader func(int) string) (LeaderCommitPlan, error) {
	return s.prepare(trigger, get, leader, false)
}

// PrepareAvailable builds a detached plan from dependency-complete vertices.
func (s *LeaderCommitState) PrepareAvailable(trigger string, view *AvailableOrderingView, leader func(int) string) (LeaderCommitPlan, error) {
	return s.prepare(trigger, view.load, leader, true)
}

func (s *LeaderCommitState) prepare(trigger string, get func(string) (OrderingVertex, error), leader func(int) string, immutable bool) (LeaderCommitPlan, error) {
	p := LeaderCommitPlan{Trigger: trigger, Frontier: s.Frontier}
	cache := map[string]OrderingVertex{}
	load := func(name string) (OrderingVertex, error) {
		if v, ok := cache[name]; ok {
			return v, nil
		}
		v, err := get(name)
		if err != nil {
			return v, err
		}
		if v.Name != name || v.Round < 1 || v.Source < 0 || len(v.Hash) == 0 {
			return v, fmt.Errorf("invalid authenticated vertex %s", name)
		}
		if !immutable {
			v = cloneOrderingVertex(v)
		}
		cache[name] = v
		return v, nil
	}
	a, err := load(trigger)
	if err != nil {
		return p, err
	}
	if leader(a.Round) != trigger {
		return p, fmt.Errorf("direct candidate %s is not scheduled leader", trigger)
	}
	if a.Round <= s.Frontier {
		return p, nil
	}

	// Check each boundary edge, then skip its already delivered ancestry.
	provisional := map[string]bool{}
	history := func(name string, useProvisional bool) (map[string]bool, error) {
		set := map[string]bool{}
		var walk func(string) error
		walk = func(n string) error {
			if set[n] || s.Delivered[n] || useProvisional && provisional[n] {
				return nil
			}
			v, e := load(n)
			if e != nil {
				return e
			}
			set[n] = true
			for _, ref := range v.References {
				u, e := load(ref.Name)
				if e != nil {
					return fmt.Errorf("%s requires %s: %w", n, ref.Name, e)
				}
				if u.Round >= v.Round {
					return fmt.Errorf("%s reference %s is not strictly earlier", n, ref.Name)
				}
				if !bytes.Equal(ref.Hash, u.Hash) {
					return fmt.Errorf("certified reference hash conflict: %s -> %s", n, ref.Name)
				}
				if e := walk(ref.Name); e != nil {
					return e
				}
			}
			return nil
		}
		if e := walk(name); e != nil {
			return nil, e
		}
		return set, nil
	}
	complete, err := history(trigger, false)
	if err != nil {
		return p, err
	}

	// Control paths must traverse delivered vertices too.
	path := func(from, to string, targetRound int) (bool, error) {
		seen := map[string]bool{}
		todo := []string{from}
		for len(todo) > 0 {
			n := todo[len(todo)-1]
			todo = todo[:len(todo)-1]
			if n == to {
				return true, nil
			}
			if seen[n] {
				continue
			}
			seen[n] = true
			v, e := load(n)
			if e != nil {
				return false, e
			}
			if v.Round <= targetRound {
				continue
			}
			for _, ref := range v.References {
				if ref.Control {
					// A direct reference is the common adjacent-leader case.
					if ref.Name == to {
						return true, nil
					}
					todo = append(todo, ref.Name)
				}
			}
		}
		return false, nil
	}
	stack := []string{trigger}
	cursor := trigger
	// Published ancestors lie at or below the frontier.
	for r := a.Round - 1; r > s.Frontier; r-- {
		l := leader(r)
		if !complete[l] {
			continue
		}
		reachable, e := path(cursor, l, r)
		if e != nil {
			return p, e
		}
		if reachable {
			stack = append(stack, l)
			cursor = l
		}
	}
	for i := len(stack) - 1; i >= 0; i-- {
		anchor := stack[i]
		set, e := history(anchor, true)
		if e != nil {
			return p, e
		}
		batch := LeaderCommitBatch{Anchor: anchor}
		for n := range set {
			v := cache[n]
			// Copy shared vertices before exposing the plan.
			if immutable {
				v = cloneOrderingVertex(v)
			}
			batch.Vertices = append(batch.Vertices, v)
			provisional[n] = true
		}
		sort.Slice(batch.Vertices, func(i, j int) bool {
			x, y := batch.Vertices[i], batch.Vertices[j]
			if x.Round != y.Round {
				return x.Round < y.Round
			}
			if x.Source != y.Source {
				return x.Source < y.Source
			}
			return bytes.Compare(x.Hash, y.Hash) < 0
		})
		p.Leaders = append(p.Leaders, anchor)
		p.Batches = append(p.Batches, batch)
	}
	p.Frontier = a.Round
	return p, nil
}

// Publish applies a validated plan under the graph lock.
func (s *LeaderCommitState) Publish(p LeaderCommitPlan) {
	for _, b := range p.Batches {
		for _, v := range b.Vertices {
			s.Delivered[v.Name] = true
		}
	}
	for _, l := range p.Leaders {
		s.ControlLeaders[l] = true
	}
	if p.Frontier > s.Frontier {
		s.Frontier = p.Frontier
	}
	delete(s.Pending, p.Trigger)
	delete(s.Blocked, p.Trigger)
}
