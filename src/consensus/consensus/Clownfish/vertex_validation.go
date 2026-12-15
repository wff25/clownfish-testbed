package dag

import "errors"

func validateClownfishVertex(name string, node *NodeClownfish, n, f int, mode string, strictQuorum bool) error {
	_, round, source, _ := ExtractName(name)
	if node == nil || round < 1 || source < 0 || source >= n || name != GetCBCName(round, source) {
		return errors.New("Clownfish invalid vertex instance")
	}
	for _, ref := range node.GetEdge() {
		if ref == nil {
			return errors.New("Clownfish nil reference")
		}
		_, r, p, _ := ExtractName(ref.NodeId)
		if r < 1 || r >= round || p < 0 || p >= n || ref.NodeId != GetCBCName(r, p) {
			return errors.New("Clownfish reference must be canonical and strictly earlier")
		}
	}
	if node.LeaderEdge != nil {
		_, r, p, _ := ExtractName(node.LeaderEdge.NodeId)
		if p != LeaderForView(r, n, mode) {
			return errors.New("Clownfish leader edge is not scheduled leader")
		}
	}
	// Apply the same random-edge checks to every sender.
	if len(node.RandomEdges) > 3 {
		return errors.New("Clownfish random-edge cap exceeded")
	}
	direct := make(map[string]bool)
	for _, refs := range [][]*NodeRef{node.StrongEdge, node.WeakEdge, node.SelfEdges} {
		for _, ref := range refs {
			direct[ref.NodeId] = true
		}
	}
	if node.LeaderEdge != nil {
		direct[node.LeaderEdge.NodeId] = true
	}
	for _, ref := range node.RandomEdges {
		_, r, p, _ := ExtractName(ref.NodeId)
		if r != round-1 || p == source || direct[ref.NodeId] {
			return errors.New("Clownfish random edge needs distinct other proposer in previous round")
		}
		direct[ref.NodeId] = true
	}
	// Accept up to three self references on the wire. Local proposals use at most one.
	if len(node.SelfEdges) > 3 {
		return errors.New("Clownfish self-edge cap exceeded")
	}
	selfSeen := make(map[string]bool, len(node.SelfEdges))
	for _, ref := range node.SelfEdges {
		_, _, p, _ := ExtractName(ref.NodeId)
		if p != source {
			return errors.New("Clownfish self edge has different owner")
		}
		if selfSeen[ref.NodeId] {
			return errors.New("Clownfish duplicate self edge")
		}
		selfSeen[ref.NodeId] = true
	}
	// Only scheduled leaders need the additional quorum proof.
	strongSources := make(map[int]bool, len(node.StrongEdge))
	for _, ref := range node.StrongEdge {
		_, r, p, _ := ExtractName(ref.NodeId)
		if r != round-1 || strongSources[p] {
			return errors.New("Clownfish strong references need previous round and distinct sources")
		}
		strongSources[p] = true
	}
	if !strictQuorum || round == 1 || source != LeaderForView(round, n, mode) {
		return nil
	}
	seen := map[int]bool{}
	previous := GetCBCName(round-1, LeaderForView(round-1, n, mode))
	hasLeader := false
	for _, ref := range node.StrongEdge {
		_, r, p, _ := ExtractName(ref.NodeId)
		if r != round-1 || seen[p] {
			return errors.New("Clownfish strong references need previous round and distinct sources")
		}
		seen[p] = true
		if ref.NodeId == previous {
			hasLeader = true
		}
	}
	if len(seen) < n-f {
		return errors.New("Clownfish leader needs quorum of strong references")
	}
	if !hasLeader && node.NVC == nil {
		return errors.New("Clownfish leader missing mandatory previous leader or NVC")
	}
	return nil
}
