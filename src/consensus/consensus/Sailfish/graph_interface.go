package dag

import (
	"container/heap"
	"container/list"
	"log"

	"clownfish/src/consensus/component"
	"clownfish/src/utils/hashTools"
	"clownfish/src/utils/serialize"
)

type HashNode interface {
	Hash() hashTools.Hash
	Encode() []byte
	Decode(data []byte) error
}

type DefaultNode struct {
}

func (n *DefaultNode) Hash() hashTools.Hash {
	return hashTools.Sha256(serialize.Serialize(*n))
}

func (t *DefaultNode) Encode() []byte {
	return serialize.Serialize(*t)
}

func (t *DefaultNode) Decode(data []byte) error {
	return serialize.Deserialize(data, t)
}

type NodeNameMinHeap []string

func (h NodeNameMinHeap) Len() int { return len(h) }
func (h NodeNameMinHeap) Less(i, j int) bool {
	_, viewI, _, _ := ExtractName(h[i])
	_, viewJ, _, _ := ExtractName(h[j])
	return viewI < viewJ
}

func (h NodeNameMinHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }

func (h *NodeNameMinHeap) Push(x interface{}) {
	*h = append(*h, x.(string))
}

func (h *NodeNameMinHeap) Pop() interface{} {
	old := *h
	n := len(old)
	x := old[n-1]
	*h = old[0 : n-1]
	return x
}

type GraphBase struct {
	N           int //num of node per view
	AdjList     map[string]map[string]bool
	SeeHistory  map[string]bool
	PendingName *NodeNameMinHeap
	logLevel    int
	log         *log.Logger
}

func NewGraphBase(n int, logLevel int, logger *log.Logger) *GraphBase {
	h := &NodeNameMinHeap{}
	heap.Init(h)
	return &GraphBase{
		N:           n,
		AdjList:     make(map[string]map[string]bool),
		SeeHistory:  make(map[string]bool),
		PendingName: h,
		logLevel:    logLevel,
		log:         logger,
	}
}

func (g *GraphBase) IsSeeEdge(name string) bool {
	for e, ok := range g.AdjList[name] {
		if ok {
			if g.SeeHistory[e] == false {
				return false
			}
		}
	}
	return true
}

func (g *GraphBase) UpdateSeeHistory() []string {
	return g.updateSeeHistory(nil)
}

func (g *GraphBase) updateSeeHistory(onFirstSeen func(string)) []string {
	updated := make([]string, 0)
	if g.logLevel > 4 {
		g.log.Println("[DEBUG] UpdateSeeHistory ini", g.PendingName)
	}
	h2 := &NodeNameMinHeap{}
	for g.PendingName.Len() > 0 {
		name := heap.Pop(g.PendingName).(string)
		if g.logLevel > 4 {
			g.log.Println("[DEBUG] try update see history for", name, g.IsSeeEdge(name), g.SeeHistory[name])
		}
		if g.IsSeeEdge(name) {
			if !g.SeeHistory[name] {
				g.SeeHistory[name] = true
				if onFirstSeen != nil {
					onFirstSeen(name)
				}
				updated = append(updated, name)
			}
		} else {
			h2.Push(name)
		}
	}
	if g.logLevel > 4 {
		g.log.Println("[DEBUG] UpdateSeeHistory remain", h2)
	}
	g.PendingName = h2
	return updated
}

func (g *GraphBase) AddNodeName(name string, edges []string) []string {
	return g.addNodeName(name, edges, nil)
}

func (g *GraphBase) addNodeName(name string, edges []string, onFirstSeen func(string)) []string {
	var updated []string
	if _, exists := g.AdjList[name]; !exists {
		g.AdjList[name] = make(map[string]bool)
		for _, eName := range edges {
			g.AdjList[name][eName] = true
		}
		heap.Push(g.PendingName, name)
		updated = g.updateSeeHistory(onFirstSeen)
	}
	return updated
}

func (g *GraphBase) DFS(start string, committed map[string]bool) []string {
	visited := make(map[string]bool)
	result := make([]string, 0)

	var dfs func(string)
	dfs = func(v string) {
		visited[v] = true
		result = append(result, v)

		for neighbor := range g.AdjList[v] {
			if !visited[neighbor] && !committed[neighbor] {
				dfs(neighbor)
			}
		}
	}

	dfs(start)
	return result
}

type CommitAnchorBase struct {
	Ordering        *component.LeaderCommitState
	CommittedNode   map[string]bool
	CommittedAnchor map[string]bool
	PendingAnchor   *list.List
	logLevel        int
	log             *log.Logger
}

func NewCommitAnchorBase(logLevel int, logger *log.Logger) *CommitAnchorBase {
	ordering := component.NewLeaderCommitState()
	return &CommitAnchorBase{
		Ordering:        ordering,
		CommittedNode:   ordering.Delivered,
		CommittedAnchor: ordering.ControlLeaders,
		PendingAnchor:   list.New(),
		logLevel:        logLevel,
		log:             logger,
	}
}

func (c *CommitAnchorBase) AddAndGetToCommit(name string, g *GraphBase, observers ...func(string, []string)) []string {
	if !c.CommittedNode[name] {
		duplicate := false
		for e := c.PendingAnchor.Front(); e != nil; e = e.Next() {
			if e.Value.(string) == name {
				duplicate = true
				break
			}
		}
		if !duplicate {
			c.PendingAnchor.PushBack(name)
		}
	}

	return c.GetToCommit(g, observers...)
}

func (c *CommitAnchorBase) GetToCommit(g *GraphBase, observers ...func(string, []string)) []string {
	toCommitAll := make([]string, 0)
	for e := c.PendingAnchor.Front(); e != nil; {
		next := e.Next()
		anchorName := e.Value.(string)
		if c.CommittedNode[anchorName] {
			c.PendingAnchor.Remove(e)
			e = next
			continue
		}
		if g.SeeHistory[anchorName] {
			c.PendingAnchor.Remove(e)
			toCommit := g.DFS(anchorName, c.CommittedNode)
			if c.logLevel > 2 {
				c.log.Println("[INFO] commitAnchor", anchorName)
			}
			for _, name := range toCommit {
				c.CommittedNode[name] = true
			}
			for _, observe := range observers {
				observe(anchorName, toCommit)
			}
			toCommitAll = append(toCommitAll, toCommit...)
		}
		e = next
	}
	return toCommitAll
}
