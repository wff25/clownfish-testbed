package dag

import (
	"fmt"
	"log"
	"strconv"
	"strings"

	"clownfish/src/byzantine"
	"clownfish/src/consensus/component"
	thressign "clownfish/src/utils/thresSign"
)

type DAG interface {
	GetMsgHandler(name string, i int) MsgHandler
}

type DAGBase struct {
	censorship        byzantine.Config
	tcMode            bool
	balancedBroadcast bool
	strictReferences  bool
	n                 int
	f                 int
	thresSign         *thressign.ThresSignContext
	database          component.Database
	persistence       *component.AsyncPersistence

	observer        component.ProposalObserver
	leaderSelection string
	certStore       *VerifiedCertStore
	cbcChannel      chan string

	logLevel int
	log      *log.Logger
}

func NewDAGBase(n, f int, thresSign *thressign.ThresSignContext, database component.Database, observer component.ProposalObserver, logger *log.Logger, logLevel int) *DAGBase {
	return &DAGBase{
		n:           n,
		f:           f,
		thresSign:   thresSign,
		database:    database,
		persistence: component.NewAsyncPersistence(database),

		observer:        observer,
		leaderSelection: component.LeaderSelectionDefault,
		certStore:       NewVerifiedCertStore(),
		log:             logger,
		logLevel:        logLevel,
		cbcChannel:      make(chan string),
	}
}

func (d *DAGBase) leaderForView(view int) int {
	return LeaderForView(view, d.n, d.leaderSelection)
}

func (d *DAGBase) protocolLabel() string {
	return clownfishProtocolLabel(d.tcMode, d.balancedBroadcast)
}

func getProposalObserver(proposal component.Proposal) component.ProposalObserver {
	if observer, ok := proposal.(component.ProposalObserver); ok {
		return observer
	}
	return nil
}

func ExtractName(name string) (string, int, int, error) {
	parts := strings.Split(name, "-")
	intParts := make([]int, 0)
	for i := 1; i < len(parts); i++ {
		pi, err := strconv.Atoi(parts[i])
		if err != nil {
			fmt.Println("conversion error")
			return "", -1, -1, nil
		}
		intParts = append(intParts, pi)
	}
	if len(parts) == 2 {
		return parts[0], intParts[0], -1, nil
	}
	if len(parts) == 3 {
		return parts[0], intParts[0], intParts[1], nil
	}
	fmt.Println("invalid format")
	return "", -1, -1, nil
}

func (dag *DAGBase) GetMsgHandler(name string, i int) MsgHandler {
	metaName, _, proposer, _ := ExtractName(name)
	switch metaName {
	case "timeout":
		if dag.tcMode {
			return newTCTimeoutHandler(i, dag.n, dag.f, name, dag.thresSign, dag.cbcChannel, dag.log, dag.logLevel)
		}
		return NewTMOHandler(i, dag.n, dag.f, name, dag.thresSign, dag.cbcChannel, dag.log, dag.logLevel)
	case "cbc":
		handler := NewCBCHandler(i, dag.n, dag.f, proposer, name, dag.thresSign, dag.database, dag.persistence, dag.cbcChannel, dag.observer, dag.certStore, dag.log, dag.logLevel, dag.leaderSelection, dag.protocolLabel())
		handler.tcMode = dag.tcMode
		handler.strictReferences = dag.strictReferences
		handler.censorshipEnabled = dag.censorship.Enabled
		handler.censorship = dag.censorship.Clone()
		return handler
	case "novote":
		return NewNOVOTEHandler(i, dag.n, dag.f, name, dag.thresSign, dag.cbcChannel, dag.log, dag.logLevel)
	case "fastvote":
		return NewFASTVOTEHandler(i, dag.n, name, dag.cbcChannel, dag.thresSign, dag.leaderSelection)
	}
	return nil
}

func GetCBCName(view int, proposer int) string {
	result := fmt.Sprintf("cbc-%d-%d", view, proposer)
	return result
}

func GetTimeoutName(view int) string {
	result := fmt.Sprintf("timeout-%d", view)
	return result
}

func GetNovoteName(view int) string {
	result := fmt.Sprintf("novote-%d", view)
	return result
}

func GetFASTVOTEName(view int, proposer int) string {
	return fmt.Sprintf("fastvote-%d-%d", view, proposer)
}
