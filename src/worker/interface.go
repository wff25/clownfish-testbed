package worker

import "time"

func (w *Worker) GenerateExcept(rem, mod int, except [][]byte) []byte {
	return w.ProposeBatchInfo(except)
}

func (w *Worker) Generate() []byte {
	return w.GenerateExcept(0, 1, nil)
}

func (w *Worker) Validate(data []byte) error {
	_, err := parseProposalEnvelope(data)
	return err
}

func (w *Worker) Commit(data []byte) {
	w.CommitWithInfo(data, -1)
}

func (w *Worker) CommitWithInfo(data []byte, view int) {
	w.commitProposalAt(data, time.Now(), view)
}

func (w *Worker) OutputChan() <-chan *WorkerOutput {
	return w.OutputCh
}
