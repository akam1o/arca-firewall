package suricata

import (
	"context"
	"sync"
	"time"
)

// VerdictPending is returned by Submit when a flow is queued for evaluation.
const VerdictPending Verdict = "pending"

// AsyncQueueState is the result state of an asynchronous verdict lookup.
type AsyncQueueState string

const (
	VerdictStatePending   AsyncQueueState = "pending"
	VerdictStateReady     AsyncQueueState = "ready"
	VerdictStateSaturated AsyncQueueState = "saturated"
)

type asyncVerdictKey struct {
	req VerdictRequest
}

// AsyncVerdictQueue is a bounded asynchronous verdict queue and cache. It
// models the VPP plugin's non-blocking verdict path: forwarding workers submit
// a flow and never block on external I/O; a single background worker evaluates
// requests and caches verdicts. Queue saturation applies the failure policy.
type AsyncVerdictQueue struct {
	capacity    int
	timeout     time.Duration
	failureDrop bool
	evaluator   VerdictEvaluator
	workers     int
	ttl         time.Duration
	now         func() time.Time

	mu         sync.Mutex
	cond       *sync.Cond
	queue      []VerdictRequest
	queued     map[VerdictRequest]bool // waiting and evaluating in this generation
	cache      map[VerdictRequest]asyncCacheEntry
	stats      AsyncQueueStats
	generation uint64
	stop       bool
	done       chan struct{}
}

type asyncCacheEntry struct {
	verdict Verdict
	expires time.Time
}

// AsyncQueueStats reports queue and verdict counters.
type AsyncQueueStats struct {
	Checks     uint64
	CacheHits  uint64
	Submitted  uint64
	QueueDrops uint64
	Allows     uint64
	Drops      uint64
	Failures   uint64
	Timeouts   uint64
	QueueDepth int
	CacheSize  int
}

// NewAsyncVerdictQueue creates and starts a bounded asynchronous verdict queue
// with one worker.
func NewAsyncVerdictQueue(capacity int, timeout time.Duration, failureDrop bool, evaluator VerdictEvaluator) *AsyncVerdictQueue {
	return NewAsyncVerdictQueueWithWorkers(capacity, 1, timeout, failureDrop, evaluator)
}

// NewAsyncVerdictQueueWithWorkers creates a bounded asynchronous verdict queue
// with workers background evaluators. workers <= 0 models worker startup
// failure: submissions remain non-blocking and saturate into the failure policy.
func NewAsyncVerdictQueueWithWorkers(capacity, workers int, timeout time.Duration, failureDrop bool, evaluator VerdictEvaluator) *AsyncVerdictQueue {
	if capacity <= 0 {
		capacity = 256
	}
	if workers < 0 {
		workers = 0
	}
	if timeout <= 0 {
		timeout = time.Second
	}
	ttl := timeout
	if ttl < 2*time.Second {
		ttl = 2 * time.Second
	}
	q := &AsyncVerdictQueue{
		capacity: capacity, workers: workers, timeout: timeout, failureDrop: failureDrop,
		evaluator: evaluator, ttl: ttl, now: time.Now,
		queued: map[VerdictRequest]bool{}, cache: map[VerdictRequest]asyncCacheEntry{},
		done: make(chan struct{}, workers),
	}
	q.cond = sync.NewCond(&q.mu)
	for i := 0; i < workers; i++ {
		go q.worker()
	}
	return q
}

// SetClock overrides the clock used for cache expiry (tests).
func (q *AsyncVerdictQueue) SetClock(now func() time.Time) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if now != nil {
		q.now = now
	}
}

func (q *AsyncVerdictQueue) failureVerdict() Verdict {
	if q.failureDrop {
		return VerdictDrop
	}
	return VerdictAllow
}

func (q *AsyncVerdictQueue) worker() {
	defer func() { q.done <- struct{}{} }()
	for {
		q.mu.Lock()
		for len(q.queue) == 0 && !q.stop {
			q.cond.Wait()
		}
		if q.stop && len(q.queue) == 0 {
			q.mu.Unlock()
			return
		}
		req := q.queue[0]
		q.queue = q.queue[1:]
		reqGen := q.generation
		q.mu.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), q.timeout)
		verdict, err := q.evaluator.Evaluate(ctx, req)
		timedOut := ctx.Err() == context.DeadlineExceeded
		cancel()
		failed := false
		if err != nil {
			failed = true
			verdict = q.failureVerdict()
		} else if verdict != VerdictAllow && verdict != VerdictDrop {
			failed = true
			verdict = q.failureVerdict()
		}
		q.mu.Lock()
		if reqGen != q.generation {
			q.mu.Unlock()
			continue
		}
		// Publish the result and release the slot together. An old worker
		// must never remove a new generation's request for the same flow.
		delete(q.queued, req)
		q.cache[req] = asyncCacheEntry{verdict: verdict, expires: q.now().Add(q.ttl)}
		if failed {
			q.stats.Failures++
			if timedOut {
				q.stats.Timeouts++
			}
		}
		if verdict == VerdictDrop {
			q.stats.Drops++
		} else {
			q.stats.Allows++
		}
		q.mu.Unlock()
	}
}

// Submit looks up a cached verdict or enqueues a request. It never blocks on
// the evaluator. For a new request it returns (VerdictPending, VerdictStatePending);
// cache hits return (verdict, VerdictStateReady); saturation returns the configured
// failure-policy verdict with VerdictStateSaturated.
func (q *AsyncVerdictQueue) Submit(req VerdictRequest) (Verdict, AsyncQueueState) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.stats.Checks++
	now := q.now()
	if entry, ok := q.cache[req]; ok {
		if entry.expires.IsZero() || now.Before(entry.expires) {
			q.stats.CacheHits++
			if entry.verdict == VerdictDrop {
				q.stats.Drops++
			} else {
				q.stats.Allows++
			}
			return entry.verdict, VerdictStateReady
		}
		delete(q.cache, req)
	}
	if q.queued[req] {
		return VerdictPending, VerdictStatePending
	}
	if len(q.queued) >= q.capacity {
		q.stats.QueueDrops++
		q.stats.Failures++
		v := q.failureVerdict()
		if v == VerdictDrop {
			q.stats.Drops++
		} else {
			q.stats.Allows++
		}
		return v, VerdictStateSaturated
	}
	q.queue = append(q.queue, req)
	q.queued[req] = true
	q.stats.Submitted++
	q.cond.Signal()
	return VerdictPending, VerdictStatePending
}

// Lookup returns a cached verdict without submitting a request.
func (q *AsyncVerdictQueue) Lookup(req VerdictRequest) (Verdict, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	entry, ok := q.cache[req]
	if !ok || (!entry.expires.IsZero() && !q.now().Before(entry.expires)) {
		if ok {
			delete(q.cache, req)
		}
		return "", false
	}
	return entry.verdict, true
}

// Reset invalidates cached verdicts and pending requests (configuration change
// or reload), discarding in-flight worker results from the previous generation.
func (q *AsyncVerdictQueue) Reset() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.generation++
	q.cache = map[VerdictRequest]asyncCacheEntry{}
	q.queue = nil
	q.queued = map[VerdictRequest]bool{}
}

// Stats returns a snapshot of queue counters.
func (q *AsyncVerdictQueue) Stats() AsyncQueueStats {
	q.mu.Lock()
	defer q.mu.Unlock()
	st := q.stats
	st.QueueDepth = len(q.queued)
	st.CacheSize = len(q.cache)
	return st
}

// Close stops the worker after draining queued requests.
func (q *AsyncVerdictQueue) Close() {
	q.mu.Lock()
	if !q.stop {
		q.stop = true
		q.cond.Broadcast()
	}
	q.mu.Unlock()
	for i := 0; i < q.workers; i++ {
		<-q.done
	}
}
