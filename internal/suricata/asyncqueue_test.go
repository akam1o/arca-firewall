package suricata

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

type funcEvaluator func(context.Context, VerdictRequest) (Verdict, error)

func (f funcEvaluator) Evaluate(ctx context.Context, req VerdictRequest) (Verdict, error) {
	return f(ctx, req)
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("condition not reached")
}

func TestAsyncVerdictQueueDelayOutageSaturationAndCache(t *testing.T) {
	req1 := VerdictRequest{Family: 4, Proto: "tcp", Src: "192.0.2.10", SrcPort: 40000, Dst: "198.51.100.10", DstPort: 443, FromZone: "trust", ToZone: "untrust", Rule: "trust|untrust|allow-web"}
	req2 := req1
	req2.SrcPort = 40001
	block := make(chan struct{})
	eval := funcEvaluator(func(ctx context.Context, req VerdictRequest) (Verdict, error) {
		<-block
		return VerdictDrop, nil
	})
	q := NewAsyncVerdictQueue(1, 100*time.Millisecond, true, eval)
	defer q.Close()
	// Delay: Submit returns immediately pending and never blocks.
	start := time.Now()
	v, state := q.Submit(req1)
	if v != VerdictPending || state != VerdictStatePending || time.Since(start) > 50*time.Millisecond {
		t.Fatalf("delayed submit: %s %s in %v", v, state, time.Since(start))
	}
	// Saturation: capacity 1 and req2 is a distinct flow; failure policy drop.
	v, state = q.Submit(req2)
	if state != VerdictStateSaturated || v != VerdictDrop {
		t.Fatalf("saturated submit: %s %s", v, state)
	}
	close(block)
	waitFor(t, func() bool {
		_, st := q.Submit(req1)
		return st == VerdictStateReady
	})
	if v, state := q.Submit(req1); state != VerdictStateReady || v != VerdictDrop {
		t.Fatalf("cached verdict: %s %s", v, state)
	}
	// Outage: evaluator error with failure-policy pass allows.
	failEval := funcEvaluator(func(ctx context.Context, req VerdictRequest) (Verdict, error) {
		return "", errors.New("outage")
	})
	q2 := NewAsyncVerdictQueue(4, 50*time.Millisecond, false, failEval)
	defer q2.Close()
	if _, state := q2.Submit(req1); state != VerdictStatePending {
		t.Fatalf("outage submit: %s", state)
	}
	waitFor(t, func() bool {
		v, st := q2.Submit(req1)
		return st == VerdictStateReady && v == VerdictAllow
	})
	st := q2.Stats()
	if st.Failures != 1 || st.Allows < 2 {
		t.Fatalf("outage stats: %+v", st)
	}
	// Timeout with failure-policy drop.
	timeoutEval := funcEvaluator(func(ctx context.Context, req VerdictRequest) (Verdict, error) {
		<-ctx.Done()
		return "", ctx.Err()
	})
	q3 := NewAsyncVerdictQueue(4, 20*time.Millisecond, true, timeoutEval)
	defer q3.Close()
	q3.Submit(req1)
	waitFor(t, func() bool {
		v, st := q3.Submit(req1)
		return st == VerdictStateReady && v == VerdictDrop
	})
	if st := q3.Stats(); st.Timeouts != 1 || st.Failures != 1 {
		t.Fatalf("timeout stats: %+v", st)
	}
	// Concurrent submits of unrelated flows are safe.
	q4 := NewAsyncVerdictQueue(64, time.Second, false, funcEvaluator(func(ctx context.Context, req VerdictRequest) (Verdict, error) {
		return VerdictAllow, nil
	}))
	defer q4.Close()
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			r := req1
			r.SrcPort = 41000 + i
			q4.Submit(r)
		}(i)
	}
	wg.Wait()
	waitFor(t, func() bool { return q4.Stats().CacheSize == 32 })
}
