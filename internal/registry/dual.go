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

// This file is the dual-endpoint selection rule for contract
// reads (user-ruled 2026-12-21): every contract read the
// follower performs runs as one complete read unit through
// dualRead, over the endpoint set the read's configuration
// carries. With one endpoint configured the unit runs exactly
// as it always has. With two or more, a read counts only when
// two endpoints answer it with fully identical complete
// results; the selection below is the whole rule, and every
// step of it is logged through the package's standing log
// channel, endpoints named by their index in the configured
// set and their scheme://host, never a full address.

// stateVerdictError marks a read unit's error as a verdict
// about the contract state delivered by an endpoint that
// answered (for example: there is no contract code at the
// address), as opposed to the endpoint not answering at all.
// A verdict is a result for selection purposes: two endpoints
// agreeing on the same verdict have answered identically, and
// a verdict from the sole reachable endpoint stands under the
// single-endpoint rule, exactly like a completed read.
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

func dualNotRead(what, detail string) error {
	return fmt.Errorf("dual contract read (%s): %s; the read counts as not read", what, detail)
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
//     results are a data anomaly, the pair is discarded and
//     the read counts as not read, with no third-endpoint
//     arbitration and no further drawing. When reachability
//     alone reduces the set to one surviving endpoint, that
//     endpoint is authoritative and its completed read (or
//     its verdict) is adopted under the single-endpoint rule.
//     When no endpoint answers, the read counts as not read.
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
	pendingIdx := -1
	var pendingRes T
	var pendingVerdict error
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
			switch {
			case oi.err == nil && oj.err == nil && equal(oi.res, oj.res):
				log.Printf("RA-TLS: dual contract read (%s): endpoints %d and %d agree; the read stands", what, i, j)
				return oi.res, nil
			case oi.verdict != nil && oj.verdict != nil && sameVerdict(oi.verdict, oj.verdict):
				log.Printf("RA-TLS: dual contract read (%s): endpoints %d and %d agree on a verdict about the contract state; it stands", what, i, j)
				return zero, oi.verdict
			default:
				log.Printf("RA-TLS: dual contract read (%s): endpoints %d and %d answered with different results; the pair is discarded and the read counts as not read", what, i, j)
				return zero, dualNotRead(what, fmt.Sprintf("endpoints %d and %d answered with different results", i, j))
			}
		case oi.answered || oj.answered:
			ans, ansIdx, silIdx, silErr := oi, i, j, oj.err
			if oj.answered {
				ans, ansIdx, silIdx, silErr = oj, j, i, oi.err
			}
			log.Printf("RA-TLS: dual contract read (%s): endpoint %d (%s) did not answer (%v); it is dropped from this read's selection", what, silIdx, endpointText(endpoints[silIdx]), silErr)
			drop(silIdx)
			pendingIdx, pendingRes, pendingVerdict = ansIdx, ans.res, ans.verdict
		default:
			log.Printf("RA-TLS: dual contract read (%s): endpoints %d (%s) and %d (%s) did not answer (%v; %v); both are dropped from this read's selection", what, i, endpointText(endpoints[i]), j, endpointText(endpoints[j]), oi.err, oj.err)
			if pendingIdx == i || pendingIdx == j {
				pendingIdx, pendingVerdict = -1, nil
			}
			drop(i)
			drop(j)
		}
	}
	if len(alive) == 1 {
		k := alive[0]
		if pendingIdx == k {
			log.Printf("RA-TLS: dual contract read (%s): endpoint %d (%s) is the only reachable endpoint left; its completed read is adopted under the single-endpoint rule", what, k, endpointText(endpoints[k]))
			if pendingVerdict != nil {
				return zero, pendingVerdict
			}
			return pendingRes, nil
		}
		o := dualAttemptOnce(ctx, endpoints, k, contract, read)
		if o.err == nil {
			log.Printf("RA-TLS: dual contract read (%s): endpoint %d (%s) is the only reachable endpoint left; its read is adopted under the single-endpoint rule", what, k, endpointText(endpoints[k]))
			return o.res, nil
		}
		if o.verdict != nil {
			return zero, o.verdict
		}
		return zero, dualNotRead(what, fmt.Sprintf("no endpoint answered (last failure: %v)", o.err))
	}
	return zero, dualNotRead(what, "no endpoint answered")
}
