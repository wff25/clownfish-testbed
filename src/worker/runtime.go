package worker

import "clownfish/src/consensus/component"

type Runtime interface {
	component.Proposal
	component.ProposalObserver
	Start()
	Stop()
	OutputChan() <-chan *WorkerOutput
}
