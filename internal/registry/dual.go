package registry

import (
	"context"
	"errors"
	"fmt"
	"log"
	"math/rand/v2"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/ethclient"
)

// This file is the multi-endpoint selection rule for
// contract reads (user-ruled 2026-12-21, restated by the
// user 2027-01-02): every contract read the follower
// performs runs as one complete read unit through dualRead,
// over the endpoint set the read's configuration carries.
// With one endpoint configured that endpoint governs and
// the unit runs exactly as it always has. With two or more,
// a read stands only when the two endpoints of a pair drawn
// at random answer it with fully identical complete
// results; a disagreement is an error, and when two
// reachable endpoints cannot be assembled from the set the
// read is an error too. The selection below is the whole
// rule, and every step of it is logged through the package's
// standing log channel, endpoints named by their index in
// the configured set and their scheme://host, never a full
// address.

// stateVerdictError marks a read unit's error as a verdict
// about the contract state delivered by an endpoint that
// answered (for example: there is no contract code at the
// address), as opposed to the endpoint not answering at all.
// A verdict is a result for selection purposes: two endpoints
// agreeing on the same verdict have answered identically,
// exactly like two identical completed reads.
type stateVerdictError struct{ verdict error }

func (e *stateVerdictError) Error() string { return e.verdict.Error() }
func (e *stateVerdictError) Unwrap() error { return e.verdict }

// stateVerdict wraps err as a state verdict for dualRead.
func stateVerdict(err error) error {
	if err == nil {
		return nil
	}
	return &stateVerdictError{verdict: err}
}

// dualOptions carries a read unit's comparison rules.
type dualOptions[T any] struct {
	// equal reports whether two complete results of the unit
	// are fully identical. Required when the set may hold more
	// than one endpoint; a nil equal with several endpoints
	// treats any two completed reads as different.
	equal func(a, b T) bool
	// sameVerdict reports whether two state verdicts are the
	// same verdict. Nil means verdicts agree only when their
	// texts are identical.
	sameVerdict func(a, b error) bool
}

// dualAttempt is one endpoint's outcome for one read unit: a
// completed read, a state verdict, or silence (the endpoint
// did not answer: a dial or transport failure, or a read that
// failed before producing a complete result).
type dualAttempt[T any] struct {
	res      T
	err      error
	verdict  error
	answered bool
}

func dualAttemptOnce[T any](ctx context.Context, endpoints []string, idx int, contract common.Address, read func(context.Context, *EthRegistry, string) (T, error)) dualAttempt[T] {
	var out dualAttempt[T]
	client, err := ethclient.Dial(endpoints[idx])
	if err != nil {
		out.err = err
		return out
	}
	reg, err := NewEthRegistryWithClient(client, contract)
	if err != nil {
		out.err = err
		return out
	}
	res, err := read(ctx, reg, endpoints[idx])
	if err == nil {
		out.res, out.answered = res, true
		return out
	}
	out.err = err
	var sve *stateVerdictError
	if errors.As(err, &sve) {
		out.verdict, out.answered = sve.verdict, true
	}
	return out
}

// dualDisagreementError is a multi-endpoint read whose drawn
// pair answered with different complete results. A
// disagreement is a data anomaly between endpoints the
// configuration names as interchangeable: the read fails
// with this error, and no other pair is drawn for the read.
type dualDisagreementError struct {
	what string
	i, j int
}

func (e *dualDisagreementError) Error() string {
	return fmt.Sprintf("dual contract read (%s): endpoints %d and %d answered with different results; the read fails", e.what, e.i, e.j)
}

// dualInsufficientError is a multi-endpoint read that could
// not assemble two reachable endpoints from the configured
// set: fewer than two endpoints answered. The read fails
// with this error; no single endpoint's read is adopted in
// a multi-endpoint configuration.
type dualInsufficientError struct {
	what       string
	configured int
	answered   int
}

func (e *dualInsufficientError) Error() string {
	return fmt.Sprintf("dual contract read (%s): %d endpoints are configured but only %d answered; two reachable endpoints are required; the read fails", e.what, e.configured, e.answered)
}

// isDualDisagreement reports whether err is a disagreement
// failure of the selection rule.
func isDualDisagreement(err error) bool {
	var de *dualDisagreementError
	return errors.As(err, &de)
}

// isDualSelectionError reports whether err is one of the
// selection rule's own failures (a disagreement, or too few
// reachable endpoints), as opposed to a state verdict an
// endpoint delivered or an ordinary single-endpoint outcome.
func isDualSelectionError(err error) bool {
	var de *dualDisagreementError
	if errors.As(err, &de) {
		return true
	}
	var ie *dualInsufficientError
	return errors.As(err, &ie)
}

// dualRead runs read as one complete contract read over the
// endpoint set, under the selection rule:
//
//   - no endpoints: the read fails, as a read with no endpoint
//     always has;
//   - one endpoint: the read runs on it alone and its outcome
//     stands exactly as returned, the standing single-endpoint
//     behaviour;
//   - two or more: pairs of endpoints are drawn at random.
//     An endpoint that does not answer is dropped and pairs
//     are drawn again from the remainder. The first pair that
//     answers in full decides the read: identical complete
//     results (or the same state verdict) stand; differing
//     results are a data anomaly and the read fails with a
//     disagreement error, with no third-endpoint arbitration
//     and no further drawing. When the remainder cannot
//     field a pair (fewer than two endpoints have answered),
//     the read fails with an insufficient-reachable error:
//     no single endpoint's read is adopted in a
//     multi-endpoint configuration.
func dualRead[T any](ctx context.Context, what string, endpoints []string, contract common.Address, read func(context.Context, *EthRegistry, string) (T, error), opts dualOptions[T]) (T, error) {
	var zero T
	if len(endpoints) == 0 {
		return zero, fmt.Errorf("dual contract read (%s): no RPC endpoint is configured", what)
	}
	if len(endpoints) == 1 {
		o := dualAttemptOnce(ctx, endpoints, 0, contract, read)
		if o.verdict != nil {
			return zero, o.verdict
		}
		return o.res, o.err
	}
	equal := opts.equal
	if equal == nil {
		equal = func(a, b T) bool { return false }
	}
	sameVerdict := opts.sameVerdict
	if sameVerdict == nil {
		sameVerdict = func(a, b error) bool { return a.Error() == b.Error() }
	}
	alive := make([]int, len(endpoints))
	for i := range alive {
		alive[i] = i
	}
	drop := func(idx int) {
		for p, v := range alive {
			if v == idx {
				alive = append(alive[:p], alive[p+1:]...)
				return
			}
		}
	}
	answeredOnce := make(map[int]bool, len(endpoints))
	for len(alive) >= 2 {
		a := rand.IntN(len(alive))
		b := rand.IntN(len(alive) - 1)
		if b >= a {
			b++
		}
		i, j := alive[a], alive[b]
		log.Printf("RA-TLS: dual contract read (%s): drew endpoints %d (%s) and %d (%s)", what, i, endpointText(endpoints[i]), j, endpointText(endpoints[j]))
		oi := dualAttemptOnce(ctx, endpoints, i, contract, read)
		oj := dualAttemptOnce(ctx, endpoints, j, contract, read)
		switch {
		case oi.answered && oj.answered:
			answeredOnce[i], answeredOnce[j] = true, true
			switch {
			case oi.err == nil && oj.err == nil && equal(oi.res, oj.res):
				log.Printf("RA-TLS: dual contract read (%s): endpoints %d and %d agree; the read stands", what, i, j)
				return oi.res, nil
			case oi.verdict != nil && oj.verdict != nil && sameVerdict(oi.verdict, oj.verdict):
				log.Printf("RA-TLS: dual contract read (%s): endpoints %d and %d agree on a verdict about the contract state; it stands", what, i, j)
				return zero, oi.verdict
			default:
				log.Printf("RA-TLS: dual contract read (%s): endpoints %d and %d answered with different results; the read fails", what, i, j)
				return zero, &dualDisagreementError{what: what, i: i, j: j}
			}
		case oi.answered || oj.answered:
			ansIdx, silIdx, silErr := i, j, oj.err
			if oj.answered {
				ansIdx, silIdx, silErr = j, i, oi.err
			}
			answeredOnce[ansIdx] = true
			log.Printf("RA-TLS: dual contract read (%s): endpoint %d (%s) did not answer (%v); it is dropped from this read's selection", what, silIdx, endpointText(endpoints[silIdx]), silErr)
			drop(silIdx)
		default:
			log.Printf("RA-TLS: dual contract read (%s): endpoints %d (%s) and %d (%s) did not answer (%v; %v); both are dropped from this read's selection", what, i, endpointText(endpoints[i]), j, endpointText(endpoints[j]), oi.err, oj.err)
			drop(i)
			drop(j)
		}
	}
	log.Printf("RA-TLS: dual contract read (%s): only %d of %d configured endpoints answered; two reachable endpoints are required; the read fails", what, len(answeredOnce), len(endpoints))
	return zero, &dualInsufficientError{what: what, configured: len(endpoints), answered: len(answeredOnce)}
}
