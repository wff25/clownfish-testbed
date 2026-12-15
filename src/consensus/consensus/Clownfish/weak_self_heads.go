package dag

import (
	"bytes"

	"clownfish/src/consensus/component"
)

// Index only authenticated self links under the graph lock.
func (g *GraphClownfish) indexWeakSelfLinks(name string) {
	node := g.Node[name]
	if node == nil {
		return
	}
	kind, round, source, err := ExtractName(name)
	if err != nil || kind != "cbc" || round < 1 || source < 0 || source >= g.N || name != GetCBCName(round, source) {
		return
	}
	for _, ref := range node.SelfEdges {
		if ref == nil || g.edgeOrdered[ref.NodeId] {
			continue
		}
		pk, pr, ps, pe := ExtractName(ref.NodeId)
		parent := g.NodeDigests[ref.NodeId]
		if pe != nil || pk != "cbc" || pr < 1 || pr >= round || ps != source || ref.NodeId != GetCBCName(pr, ps) || parent == nil || !bytes.Equal(parent.NodeHash, ref.NodeHash) {
			continue
		}
		// Rebuilds may visit children before parents.
		if g.weakSelfChildren == nil {
			g.weakSelfChildren = make(map[string]map[string]struct{})
		}
		if g.weakSelfChildren[ref.NodeId] == nil {
			g.weakSelfChildren[ref.NodeId] = make(map[string]struct{})
		}
		g.weakSelfChildren[ref.NodeId][name] = struct{}{}
	}
}

func (g *GraphClownfish) retireWeakSelfLinks(name string) {
	if node := g.Node[name]; node != nil {
		for _, ref := range node.SelfEdges {
			if ref != nil {
				children := g.weakSelfChildren[ref.NodeId]
				delete(children, name)
				if len(children) == 0 {
					delete(g.weakSelfChildren, ref.NodeId)
				}
			}
		}
	}
	delete(g.weakSelfChildren, name)
}

// Follow self links up to view-2. Cache heads only for this proposal.
func (g *GraphClownfish) newestWeakSelfHead(name string, maxRound int, memo map[string]string, work *component.EdgeSelectionWork) string {
	if head, ok := memo[name]; ok {
		return head
	}
	best := name
	_, bestRound, _, _ := ExtractName(best)
	if len(g.weakSelfChildren[name]) > 0 {
		work.Nodes++
	}
	for child := range g.weakSelfChildren[name] {
		work.Edges++
		_, round, _, _ := ExtractName(child)
		if round > maxRound || !g.edgeAvailable[child] || g.edgeOrdered[child] {
			continue
		}
		head := g.newestWeakSelfHead(child, maxRound, memo, work)
		_, headRound, _, _ := ExtractName(head)
		if headRound > bestRound || headRound == bestRound && head < best {
			best, bestRound = head, headRound
		}
	}
	memo[name] = best
	return best
}
