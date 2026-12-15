package main

import "clownfish/src/node"

func crashNodeIDSet(nodeConfig node.NodeConfig) map[int]bool {
	set := make(map[int]bool, len(nodeConfig.CrashNodes))
	if !nodeConfig.CrashEnabled {
		return set
	}
	for _, id := range nodeConfig.CrashNodes {
		set[id] = true
	}
	return set
}

func aliveNodeIDs(nodeConfig node.NodeConfig) []int {
	return nodeConfig.AliveNodes()
}

func isCrashNodeID(nodeConfig node.NodeConfig, nodeID int) bool {
	return nodeConfig.CrashEnabled && nodeConfig.IsCrashNode(nodeID)
}
