package suricata

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
)

type funcEvaluator func(context.Context, VerdictRequest) (Verdict, error)

func (f funcEvaluator) Evaluate(ctx context.Context, req VerdictRequest) (Verdict, error) {
	return f(ctx, req)
}

// waitForTimeout only bounds how long a broken implementation can stall a
// test; passing tests never wait this long.
const waitForTimeout = 30 * time.Second

// fixedClock keeps cached verdicts from expiring while a test polls.
func fixedClock() time.Time { return time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC) }

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(waitForTimeout)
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
	started := make(chan struct{}, 1)
	eval := funcEvaluator(func(ctx context.Context, req VerdictRequest) (Verdict, error) {
		select {
		case started <- struct{}{}:
		case <-ctx.Done():
			return "", ctx.Err()
		}
		select {
		case <-block:
			return VerdictDrop, nil
		case <-ctx.Done():
			return "", ctx.Err()
		}
	})
	q := NewAsyncVerdictQueue(1, time.Minute, true, eval)
	defer q.Close()
	q.SetClock(fixedClock)
	release := sync.OnceFunc(func() { close(block) })
	defer release()
	// Delay: Submit returns pending while the evaluator is still blocked.
	v, state := q.Submit(req1)
	if v != VerdictPending || state != VerdictStatePending {
		t.Fatalf("delayed submit: %s %s", v, state)
	}
	select {
	case <-started:
	case <-time.After(waitForTimeout):
		t.Fatal("evaluation did not start")
	}
	if v, state := q.Submit(req1); v != VerdictPending || state != VerdictStatePending {
		t.Fatalf("in-flight duplicate: %s %s", v, state)
	}
	if st := q.Stats(); st.Submitted != 1 || st.QueueDepth != 1 {
		t.Fatalf("in-flight stats: %+v", st)
	}
	// Saturation: capacity 1 and req2 is a distinct flow; failure policy drop.
	v, state = q.Submit(req2)
	if state != VerdictStateSaturated || v != VerdictDrop {
		t.Fatalf("saturated submit: %s %s", v, state)
	}
	release()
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
	q2 := NewAsyncVerdictQueue(4, time.Minute, false, failEval)
	defer q2.Close()
	q2.SetClock(fixedClock)
	if _, state := q2.Submit(req1); state != VerdictStatePending {
		t.Fatalf("outage submit: %s", state)
	}
	waitFor(t, func() bool {
		v, st := q2.Submit(req1)
		return st == VerdictStateReady && v == VerdictAllow
	})
	// One allow for the failed evaluation and one for every cache hit.
	st := q2.Stats()
	if st.Submitted != 1 || st.Failures != 1 || st.Timeouts != 0 || st.CacheHits == 0 || st.Allows != st.CacheHits+1 || st.Drops != 0 {
		t.Fatalf("outage stats: %+v", st)
	}
	// Timeout with failure-policy drop.
	timeoutEval := funcEvaluator(func(ctx context.Context, req VerdictRequest) (Verdict, error) {
		<-ctx.Done()
		return "", ctx.Err()
	})
	q3 := NewAsyncVerdictQueue(4, 20*time.Millisecond, true, timeoutEval)
	defer q3.Close()
	q3.SetClock(fixedClock)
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

func TestAsyncVerdictQueueParallelWorkersDuplicateSuppressionAndStartupFailure(t *testing.T) {
	req := VerdictRequest{Family: 4, Proto: "tcp", Src: "192.0.2.10", SrcPort: 40000, Dst: "198.51.100.10", DstPort: 443, FromZone: "trust", ToZone: "untrust", Rule: "r"}
	started := make(chan struct{}, 4)
	release := make(chan struct{})
	calls := map[string]int{}
	var mu sync.Mutex
	eval := funcEvaluator(func(ctx context.Context, r VerdictRequest) (Verdict, error) {
		select {
		case started <- struct{}{}:
		default:
		}
		select {
		case <-release:
		case <-ctx.Done():
			return "", ctx.Err()
		}
		mu.Lock()
		calls[fmt.Sprintf("%d", r.SrcPort)]++
		mu.Unlock()
		return VerdictAllow, nil
	})
	q := NewAsyncVerdictQueueWithWorkers(8, 4, time.Minute, false, eval)
	defer q.Close()
	q.SetClock(fixedClock)
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	// Submit 4 distinct flows; all four workers hold one while none is released.
	for i := 0; i < 4; i++ {
		r := req
		r.SrcPort = 41000 + i
		if v, st := q.Submit(r); st != VerdictStatePending || v != VerdictPending {
			t.Fatalf("parallel submit %d: %s %s", i, v, st)
		}
	}
	for i := 0; i < 4; i++ {
		select {
		case <-started:
		case <-time.After(waitForTimeout):
			t.Fatalf("only %d of 4 verdict workers evaluate concurrently", i)
		}
	}
	// Duplicate submissions for one pending flow are suppressed.
	rDup := req
	rDup.SrcPort = 42000
	q.Submit(rDup)
	q.Submit(rDup)
	unblock()
	waitFor(t, func() bool {
		v, st := q.Submit(rDup)
		return st == VerdictStateReady && v == VerdictAllow
	})
	waitFor(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		if len(calls) < 5 {
			return false
		}
		for _, n := range calls {
			if n != 1 {
				return false
			}
		}
		return true
	})
	if st := q.Stats(); st.Submitted != 5 {
		t.Fatalf("duplicate flow submitted: %+v", st)
	}
	// Worker startup failure: no workers running; Submit never blocks and saturates into failure policy.
	qfail := NewAsyncVerdictQueueWithWorkers(1, 0, 50*time.Millisecond, true, eval)
	defer qfail.Close()
	v, st := qfail.Submit(req)
	if v != VerdictPending || st != VerdictStatePending {
		t.Fatalf("zero-worker first submit: %s %s", v, st)
	}
	v, st = qfail.Submit(req)
	if v != VerdictPending || st != VerdictStatePending {
		// duplicate pending flow is still pending, not saturated
		t.Fatalf("duplicate pending submit: %s %s", v, st)
	}
	r2 := req
	r2.SrcPort = 43000
	v, st = qfail.Submit(r2)
	if v != VerdictDrop || st != VerdictStateSaturated {
		t.Fatalf("zero-worker saturation: %s %s", v, st)
	}
}

func TestAsyncVerdictQueueWorkerStartupFailureNoSyncFallback(t *testing.T) {
	req := VerdictRequest{Family: 4, Proto: "tcp", Src: "192.0.2.10", SrcPort: 40000, Dst: "198.51.100.10", DstPort: 443, FromZone: "trust", ToZone: "untrust", Rule: "r"}
	calls := 0
	eval := funcEvaluator(func(ctx context.Context, r VerdictRequest) (Verdict, error) {
		calls++
		return VerdictAllow, nil
	})
	q := NewAsyncVerdictQueueWithWorkers(1, 0, 50*time.Millisecond, true, eval)
	defer q.Close()
	r1 := req
	v, st := q.Submit(r1)
	if v != VerdictPending || st != VerdictStatePending {
		t.Fatalf("first submit: %s %s", v, st)
	}
	r2 := req
	r2.SrcPort = 40001
	v, st = q.Submit(r2)
	if v != VerdictDrop || st != VerdictStateSaturated {
		t.Fatalf("worker failure should apply drop failure policy: %s %s", v, st)
	}
	if calls != 0 {
		t.Fatalf("worker failure invoked evaluator synchronously: %d calls", calls)
	}
	if st := q.Stats(); st.QueueDrops != 1 || st.Failures != 1 || st.Drops != 1 {
		t.Fatalf("worker failure stats: %+v", st)
	}
}
