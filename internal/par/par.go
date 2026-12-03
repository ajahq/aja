// Package par runs independent calls concurrently with a bound. It is for
// network calls that do not depend on each other (the k8s API, ntfy, the
// sweeps); a caller that needs an order between two calls runs them one
// after the other instead.
package par

import (
	"fmt"
	"log/slog"
	"runtime/debug"
	"sync"
)

// PanicError is the error a call that panicked is turned into.
type PanicError struct {
	Value any
}

func (e *PanicError) Error() string { return fmt.Sprintf("panic in a concurrent call: %v", e.Value) }

// guard runs fn(i) and turns a panic into a *PanicError, logging its stack.
// A panic in a worker goroutine would otherwise crash the whole process.
func guard(i int, fn func(i int) error) (err error) {
	defer func() {
		if r := recover(); r != nil {
			slog.Error("panic in a concurrent call", "index", i, "panic", fmt.Sprint(r), "stack", string(debug.Stack()))
			err = &PanicError{Value: r}
		}
	}()
	return fn(i)
}

// Each runs fn(i) for every i in [0, n) with at most limit calls in flight
// and returns once all of them have returned. A limit below 1 is 1. The
// callers write their result into a slot indexed by i, so the results keep
// the order of the input whatever order the calls finish in. A fn that panics
// does not crash the process: the panic is recovered and its stack is logged
// (use Errors to get it back as that call's error).
func Each(n, limit int, fn func(i int)) {
	run(n, limit, func(i int) error { fn(i); return nil })
}

// run is the pool; it returns the error of every index.
func run(n, limit int, fn func(i int) error) []error {
	if n <= 0 {
		return nil
	}
	errs := make([]error, n)
	if limit < 1 {
		limit = 1
	}
	if limit > n {
		limit = n
	}
	if limit == 1 {
		for i := 0; i < n; i++ {
			errs[i] = guard(i, fn)
		}
		return errs
	}
	var wg sync.WaitGroup
	next := make(chan int)
	wg.Add(limit)
	for w := 0; w < limit; w++ {
		go func() {
			defer wg.Done()
			for i := range next {
				errs[i] = guard(i, fn)
			}
		}()
	}
	for i := 0; i < n; i++ {
		next <- i
	}
	close(next)
	wg.Wait()
	return errs
}

// Errors runs the calls concurrently (at most limit at a time) and returns
// their errors in the order of the calls, nil for a call that succeeded. A
// call that panics is reported as a *PanicError in its slot (its stack is
// logged); the other calls still run.
func Errors(limit int, calls ...func() error) []error {
	errs := run(len(calls), limit, func(i int) error { return calls[i]() })
	if errs == nil {
		return []error{}
	}
	return errs
}

// First returns the first non-nil error of errs in order, or nil. It keeps
// the precedence of a sequence of calls that stopped at the first failure.
func First(errs []error) error {
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}
