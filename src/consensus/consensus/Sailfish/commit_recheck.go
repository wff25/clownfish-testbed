package dag

import "clownfish/src/consensus/component"

// commitCandidates rechecks leaders whose missing ancestry just arrived.
func (dag *Sailfish) commitCandidates(eventView int, updatedNames []string) []int {
	return component.CommitCandidates(eventView, updatedNames, ExtractName, dag.cjStrategy.GetAnchor)
}

func (dag *Sailfish) recheckCommits(eventView int, updatedNames []string) {
	for _, view := range dag.commitCandidates(eventView, updatedNames) {
		if ok, anchor := dag.cjStrategy.canCommitForPublication(view); ok {
			dag.cjStrategy.CommitAnchor(anchor, dag.proposal)
		}
	}
}
