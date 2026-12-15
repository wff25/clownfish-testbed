package component

import (
	"bytes"
	"fmt"
)

// AvailableOrderingView tracks authenticated vertices under the graph lock.
type AvailableOrderingView struct {
	entries map[string]*availableOrderingEntry
	// Each child waits once per parent and pins its expected hash.
	waiters map[string]map[string]string
}

type availableOrderingEntry struct {
	vertex    OrderingVertex
	remaining int
	ready     bool
	blocked   error
}

func NewAvailableOrderingView() *AvailableOrderingView {
	return &AvailableOrderingView{
		entries: make(map[string]*availableOrderingEntry),
		waiters: make(map[string]map[string]string),
	}
}

// HasCandidate checks identity only, including vertices waiting for ancestors.
func (v *AvailableOrderingView) HasCandidate(name string, hash []byte) bool {
	if v == nil {
		return false
	}
	e := v.entries[name]
	return e != nil && bytes.Equal(e.vertex.Hash, hash)
}

func (v *AvailableOrderingView) Ready(name string) bool {
	if v == nil {
		return false
	}
	e := v.entries[name]
	return e != nil && e.ready
}

// Admit freezes a verified vertex and returns all newly available vertices.
func (v *AvailableOrderingView) Admit(vertex OrderingVertex) ([]string, error) {
	if v == nil {
		return nil, fmt.Errorf("available ordering: nil view")
	}
	if vertex.Name == "" || vertex.Round < 1 || vertex.Source < 0 || len(vertex.Hash) == 0 {
		return nil, fmt.Errorf("invalid authenticated vertex %s", vertex.Name)
	}
	if existing := v.entries[vertex.Name]; existing != nil {
		if !bytes.Equal(existing.vertex.Hash, vertex.Hash) {
			return nil, fmt.Errorf("conflicting authenticated vertex instance %s", vertex.Name)
		}
		return nil, nil
	}

	// Check conflicting hashes before deduplicating parents.
	expected := make(map[string]string, len(vertex.References))
	for _, ref := range vertex.References {
		if ref.Name == "" || len(ref.Hash) == 0 {
			return nil, fmt.Errorf("invalid authenticated reference in %s", vertex.Name)
		}
		if ref.Name == vertex.Name {
			return nil, fmt.Errorf("%s reference %s is not strictly earlier", vertex.Name, ref.Name)
		}
		hash := string(ref.Hash)
		if prior, exists := expected[ref.Name]; exists && prior != hash {
			return nil, fmt.Errorf("certified reference hash conflict: %s -> %s", vertex.Name, ref.Name)
		}
		expected[ref.Name] = hash
		if parent := v.entries[ref.Name]; parent != nil {
			if err := availableOrderingParentError(vertex, ref.Name, hash, parent); err != nil {
				return nil, err
			}
		}
	}

	if v.entries == nil {
		v.entries = make(map[string]*availableOrderingEntry)
	}
	if v.waiters == nil {
		v.waiters = make(map[string]map[string]string)
	}
	e := &availableOrderingEntry{vertex: cloneOrderingVertex(vertex)}
	v.entries[vertex.Name] = e
	for name, hash := range expected {
		if parent := v.entries[name]; parent != nil && parent.ready {
			continue
		}
		if v.waiters[name] == nil {
			v.waiters[name] = make(map[string]string)
		}
		v.waiters[name][vertex.Name] = hash
		e.remaining++
	}
	if e.remaining != 0 {
		return nil, nil
	}

	e.ready = true
	newReady := []string{vertex.Name}
	for i := 0; i < len(newReady); i++ {
		parentName := newReady[i]
		parent := v.entries[parentName]
		children := v.waiters[parentName]
		delete(v.waiters, parentName)
		for childName, hash := range children {
			child := v.entries[childName]
			if child == nil || child.ready || child.blocked != nil {
				continue
			}
			if err := availableOrderingParentError(child.vertex, parentName, hash, parent); err != nil {
				v.block(childName, err)
				continue
			}
			child.remaining--
			if child.remaining == 0 {
				child.ready = true
				newReady = append(newReady, childName)
			}
		}
	}
	return newReady, nil
}

func availableOrderingParentError(child OrderingVertex, parentName, expectedHash string, parent *availableOrderingEntry) error {
	if parent.vertex.Round >= child.Round {
		return fmt.Errorf("%s reference %s is not strictly earlier", child.Name, parentName)
	}
	if string(parent.vertex.Hash) != expectedHash {
		return fmt.Errorf("certified reference hash conflict: %s -> %s", child.Name, parentName)
	}
	if parent.blocked != nil {
		return fmt.Errorf("%s requires %s: %w", child.Name, parentName, parent.blocked)
	}
	return nil
}

func (v *AvailableOrderingView) block(name string, err error) {
	type blockedEntry struct {
		name string
		err  error
	}
	todo := []blockedEntry{{name: name, err: err}}
	for i := 0; i < len(todo); i++ {
		next := todo[i]
		e := v.entries[next.name]
		if e == nil || e.ready || e.blocked != nil {
			continue
		}
		e.blocked = next.err
		for _, ref := range e.vertex.References {
			waiting := v.waiters[ref.Name]
			delete(waiting, next.name)
			if len(waiting) == 0 {
				delete(v.waiters, ref.Name)
			}
		}
		for child := range v.waiters[next.name] {
			todo = append(todo, blockedEntry{name: child, err: fmt.Errorf("%s requires %s: %w", child, next.name, next.err)})
		}
		delete(v.waiters, next.name)
	}
}

// load returns a read-only alias of the stored vertex.
func (v *AvailableOrderingView) load(name string) (OrderingVertex, error) {
	if v == nil || v.entries[name] == nil {
		return OrderingVertex{}, fmt.Errorf("missing authenticated body %s", name)
	}
	e := v.entries[name]
	if e.blocked != nil {
		return OrderingVertex{}, e.blocked
	}
	if !e.ready {
		return OrderingVertex{}, fmt.Errorf("unavailable authenticated ancestry %s", name)
	}
	return e.vertex, nil
}

// Copy returns a detached available vertex for consumers outside the planner.
func (v *AvailableOrderingView) Copy(name string) (OrderingVertex, error) {
	vertex, err := v.load(name)
	if err != nil {
		return OrderingVertex{}, err
	}
	return cloneOrderingVertex(vertex), nil
}

func cloneOrderingVertex(vertex OrderingVertex) OrderingVertex {
	vertex.Hash = append([]byte(nil), vertex.Hash...)
	vertex.Proposal = append([]byte(nil), vertex.Proposal...)
	vertex.References = append([]OrderingReference(nil), vertex.References...)
	for i := range vertex.References {
		vertex.References[i].Hash = append([]byte(nil), vertex.References[i].Hash...)
	}
	return vertex
}
