package par

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestEachRunsConcurrentlyUpToLimit(t *testing.T) {
	var inFlight, peak atomic.Int32
	release := make(chan struct{})
	var once sync.Once
	done := make(chan struct{})
	go func() {
		Each(10, 4, func(i int) {
			n := inFlight.Add(1)
			for {
				p := peak.Load()
				if n <= p || peak.CompareAndSwap(p, n) {
					break
				}
			}
			if n == 4 {
				once.Do(func() { close(release) })
			}
			<-release
			time.Sleep(5 * time.Millisecond)
			inFlight.Add(-1)
		})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("four calls were never in flight together")
	}
	if p := peak.Load(); p != 4 {
		t.Fatalf("peak in flight = %d, want 4", p)
	}
}

func TestEachRunsEveryIndexOnce(t *testing.T) {
	seen := make([]int32, 50)
	Each(50, 8, func(i int) { atomic.AddInt32(&seen[i], 1) })
	for i, n := range seen {
		if n != 1 {
			t.Fatalf("index %d ran %d times", i, n)
		}
	}
	Each(0, 4, func(int) { t.Fatal("ran with n = 0") })
	Each(3, 0, func(int) {}) // a limit below 1 is 1
}

func TestErrorsKeepsCallOrder(t *testing.T) {
	a, b := errors.New("a"), errors.New("b")
	gate := make(chan struct{})
	errs := Errors(4,
		func() error { <-gate; return a },
		func() error { defer close(gate); return b },
		func() error { return nil },
	)
	if errs[0] != a || errs[1] != b || errs[2] != nil {
		t.Fatalf("errs = %v", errs)
	}
	if First(errs) != a {
		t.Fatalf("First = %v, want a", First(errs))
	}
	if First([]error{nil, nil}) != nil {
		t.Fatal("First of no errors is not nil")
	}
}

func TestErrorsTurnsAPanicIntoThatSlotsError(t *testing.T) {
	ran := make([]atomic.Bool, 3)
	errs := Errors(3,
		func() error { ran[0].Store(true); return nil },
		func() error { ran[1].Store(true); panic("boom") },
		func() error { ran[2].Store(true); return errors.New("plain") },
	)
	var pe *PanicError
	if !errors.As(errs[1], &pe) || pe.Value != "boom" {
		t.Fatalf("errs[1] = %v, want the panic", errs[1])
	}
	if errs[0] != nil || errs[2] == nil || errors.As(errs[2], new(*PanicError)) {
		t.Fatalf("errs = %v", errs)
	}
	for i := range ran {
		if !ran[i].Load() {
			t.Fatalf("call %d did not run", i)
		}
	}
	if First(errs) != errs[1] {
		t.Fatal("First does not return the panic error")
	}
	// The sequential path (limit 1) is guarded too.
	errs = Errors(1, func() error { panic("again") })
	if !errors.As(errs[0], &pe) || pe.Value != "again" {
		t.Fatalf("errs = %v", errs)
	}
}

func TestEachSurvivesAPanicAndRunsTheRest(t *testing.T) {
	var done atomic.Int32
	Each(10, 4, func(i int) {
		if i == 3 {
			panic("worker down")
		}
		done.Add(1)
	})
	if done.Load() != 9 {
		t.Fatalf("%d calls finished, want 9", done.Load())
	}
}
