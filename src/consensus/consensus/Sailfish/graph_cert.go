package dag

import (
	"log"
	"sync"

	"clownfish/src/consensus/component"
	"clownfish/src/utils/hashTools"
	"clownfish/src/utils/serialize"
)

type Node struct {
	DefaultNode
	StrongEdge []*QC
	WeakEdge   []*QC
	Proposal   []byte
}

func newNode(strongEdge []*QC, weakEdge []*QC, proposal []byte) *Node {
	return &Node{
		StrongEdge: strongEdge,
		WeakEdge:   weakEdge,
		Proposal:   proposal,
	}
}

func LoadNodeFromDatabase(database component.Database, nodeHash hashTools.Hash) (*Node, error) {
	var node Node
	nodeBytes, err := database.Get(nodeHash)
	if err != nil {
		return nil, err
	}
	err = serialize.Deserialize(nodeBytes, &node)
	if err != nil {
		return nil, err
	}
	return &node, nil
}

func (n *Node) GetEdge() []*QC {
	edges := make([]*QC, 0, len(n.StrongEdge)+len(n.WeakEdge))
	edges = append(edges, n.StrongEdge...)
	edges = append(edges, n.WeakEdge...)
	return edges
}

type CertGraph struct {
	N     int //num of node per view
	Nodes map[string]*Node
	Cert  map[string]*QC
	GraphBase
}

func NewCertGraph(n int, logLevel int, logger *log.Logger) *CertGraph {
	return &CertGraph{
		N:         n,
		Nodes:     make(map[string]*Node),
		Cert:      make(map[string]*QC),
		GraphBase: *NewGraphBase(n, logLevel, logger),
	}
}

func (g *CertGraph) HasEnoughQC(view int, n int, threshold int) bool {
	counter := 0
	for i := 0; i < n; i++ {
		if _, ok := g.Cert[GetCBCName(view, i)]; ok {
			counter++
		}
	}
	return counter >= threshold
}

func (g *CertGraph) HasEnoughQCTo(name string, view int, n int, threshold int) bool {
	counter := 0
	for i := 0; i < n; i++ {
		if adj, ok := g.AdjList[GetCBCName(view, i)]; ok {
			if adj[name] {
				counter++
			}
		}
	}
	return counter >= threshold
}

func (g *CertGraph) GetQCPerView(view int, n int) []*QC {
	result := make([]*QC, 0)
	for i := 0; i < n; i++ {
		if qc, ok := g.Cert[GetCBCName(view, i)]; ok {
			result = append(result, qc)
		}
	}
	return result
}

func (g *CertGraph) AddNodeAndItsEdge(node *Node, name string) []string {
	updated := make([]string, 0)
	if _, exists := g.Nodes[name]; !exists {
		g.Nodes[name] = node
		edgeQCs := node.GetEdge()
		edgeNames := make([]string, 0)
		for _, qc := range edgeQCs {
			nodeId := qc.GetID()
			edgeNames = append(edgeNames, nodeId)
			if _, exists := g.Cert[nodeId]; !exists {
				g.Cert[nodeId] = qc
			}
		}
		updated = g.AddNodeName(name, edgeNames)
	}
	return updated
}

func (g *CertGraph) AddCert(qc *QC, name string) {
	_, exists := g.Cert[name]
	if !exists {
		g.Cert[name] = qc
	}
}

func (g *CertGraph) DeleteNode(name string) {
	delete(g.Nodes, name)
}

type CommitAndJumpTusk struct {
	Lock  sync.RWMutex
	Graph *CertGraph
	CommitAnchorBase
	database component.Database
	n        int
	f        int
	logLevel int
	log      *log.Logger
}

func NewCommitAndJumpTusk(n, f int, database component.Database, logger *log.Logger, logLevel int) *CommitAndJumpTusk {
	return &CommitAndJumpTusk{
		Graph:            NewCertGraph(n, logLevel, logger),
		CommitAnchorBase: *NewCommitAnchorBase(logLevel, logger),
		database:         database,
		n:                n,
		f:                f,
		logLevel:         logLevel,
		log:              logger,
	}
}

func (c *CommitAndJumpTusk) AddNode(name string, nodeQC *QC, node *Node) []string {
	c.Lock.Lock()
	defer c.Lock.Unlock()
	c.Graph.AddCert(nodeQC, name)
	updated := c.Graph.AddNodeAndItsEdge(node, name)
	return updated
}

func (c *CommitAndJumpTusk) CanJump(view int) (bool, int) {
	c.Lock.RLock()
	defer c.Lock.RUnlock()
	result := c.Graph.HasEnoughQC(view, c.n, c.n-c.f)

	return result, view + 1
}

func (c *CommitAndJumpTusk) TryCommitUponUpdate(name string, proposal component.Proposal) {
	_, view, _, _ := ExtractName(name)
	for v := view - 1; v <= view; v++ {
		flagCanCommit, commitAnchor := c.CanCommit(v)
		if c.logLevel > 2 {
			c.log.Println("[DEBUG] CanCommit", flagCanCommit, v, commitAnchor)
		}
		if flagCanCommit {
			c.CommitAnchor(commitAnchor, proposal)
		}
	}
}

func (c *CommitAndJumpTusk) CanCommit(view int) (bool, string) {
	anchor, ok := c.GetAnchor(view)
	anchorName := GetCBCName(view, anchor)
	if ok && c.Graph.SeeHistory[anchorName] {
		c.Lock.RLock()
		result := c.Graph.HasEnoughQCTo(anchorName, view+1, c.n, c.f+1)
		c.Lock.RUnlock()
		return result, anchorName
	} else {
		return false, ""
	}
}

func (c *CommitAndJumpTusk) CommitAnchor(name string, proposal component.Proposal) {
	c.Lock.Lock()
	toCommit := c.AddAndGetToCommit(name, &c.Graph.GraphBase)
	for _, name := range toCommit {
		node := c.Graph.Nodes[name]
		c.log.Println("[INFO] commit", name)
		_, view, _, _ := ExtractName(name)
		go component.CommitProposalWithInfo(proposal, node.Proposal, view)
		c.Graph.DeleteNode(name)
	}
	c.Lock.Unlock()
}

func (c *CommitAndJumpTusk) GetAnchor(view int) (int, bool) {
	if view%2 == 0 {
		return -1, false
	} else {
		a := ReproducibleRandomWithSeed(view, c.n)
		return a, true
	}
}

func (c *CommitAndJumpTusk) GetEdge(view int) ([]*QC, []*QC) {
	c.Lock.RLock()
	defer c.Lock.RUnlock()
	strongEdge := c.Graph.GetQCPerView(view-1, c.n)
	return strongEdge, nil
}

func (c *CommitAndJumpTusk) PrintGraph() map[string]map[string]bool {
	c.Lock.RLock()
	defer c.Lock.RUnlock()
	return c.Graph.AdjList
}
