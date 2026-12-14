package ratlsboot

import "github.com/rqlite/rqlite/v10/internal/registry"

// FormationMode is the cluster-formation verdict for one node,
// adjudicated from the adopted contract node list and the node's
// own advertised Raft address. When several fresh nodes start at
// the same time against the same multi-node list, an unmediated
// reading of the list makes every node try to join the others and
// none of them bootstraps, so no cluster ever forms. The verdict
// exists to break that symmetry deterministically: every node
// computes it from the same adopted list, so exactly one node in
// the deployment is told to create the cluster and every other
// fresh node is told to join that one.
type FormationMode int

const (
	// FormationSolo: the adopted list names no node besides this
	// one (or no list at all). The node bootstraps on its own, or
	// sits on its existing state, exactly as a single-node
	// deployment does.
	FormationSolo FormationMode = iota

	// FormationJoinAll: the node already has Raft state, so the
	// existing behaviour stands and state wins: the join targets
	// are every other entry of the list. A node with committed
	// state is never told to bootstrap by this verdict.
	FormationJoinAll

	// FormationJoinDesignated: a fresh node which is not the
	// designated bootstrapper. It joins the designated node
	// only, retrying while that node is still starting.
	FormationJoinDesignated

	// FormationProbeThenBootstrap: a fresh node which is the
	// designated bootstrapper. Before creating a cluster it
	// probes the other entries for a cluster that already
	// exists (its own volume may have been reset while the
	// deployment lived on); it bootstraps only when no existing
	// cluster answers.
	FormationProbeThenBootstrap
)

// Formation is the adjudicated verdict: the mode, the designated
// bootstrapper's Raft address (the first usable entry of the
// adopted list, empty when the list has none), and the join
// targets the mode calls for (for FormationProbeThenBootstrap,
// the probe targets; for the join modes, the join targets).
type Formation struct {
	Mode       FormationMode
	Designated string
	JoinAddrs  []string
}

// AdjudicateFormation computes the formation verdict from the
// adopted contract node list, the node's own advertised Raft
// address, and whether the node already holds Raft state. The
// designated bootstrapper is the first list entry with a Raft
// address; list order is part of the adopted configuration, so
// every node adjudicates from the same order and reaches the
// same designation. Entries with an empty Raft address name no
// reachable node and take no part.
func AdjudicateFormation(nodes []registry.NodeEntry, self string, hasState bool) Formation {
	var designated string
	var others []string
	for _, n := range nodes {
		if n.Raft == "" {
			continue
		}
		if designated == "" {
			designated = n.Raft
		}
		if n.Raft != self {
			others = append(others, n.Raft)
		}
	}
	if len(others) == 0 {
		return Formation{Mode: FormationSolo, Designated: designated}
	}
	if hasState {
		return Formation{Mode: FormationJoinAll, Designated: designated, JoinAddrs: others}
	}
	if designated == self {
		return Formation{Mode: FormationProbeThenBootstrap, Designated: designated, JoinAddrs: others}
	}
	return Formation{Mode: FormationJoinDesignated, Designated: designated, JoinAddrs: []string{designated}}
}
