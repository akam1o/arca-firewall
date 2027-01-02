package daemon

import (
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/akam1o/arca-firewall/internal/config"
	"github.com/akam1o/arca-firewall/internal/dataplane"
)

type flowTracer struct {
	cfg       config.FlowTraceOptions
	re        *regexp.Regexp
	started   time.Time
	lines     []string
	bytes     int
	truncated bool
	writeErr  string
}

func newFlowTracer(cfg config.FlowTraceOptions, now time.Time) *flowTracer {
	t := &flowTracer{cfg: cfg, started: now}
	if cfg.Match != "" {
		t.re = regexp.MustCompile(cfg.Match)
	}
	return t
}

func (t *flowTracer) active(now time.Time) bool {
	if t == nil {
		return false
	}
	return now.Sub(t.started) < time.Duration(t.cfg.Duration)*time.Second
}

func (t *flowTracer) record(line string, now time.Time) bool {
	if t == nil || !t.active(now) {
		return false
	}
	if t.re != nil && !t.re.MatchString(line) {
		return false
	}
	if len(t.lines) >= t.cfg.Records {
		t.truncated = true
		return false
	}
	rec := fmt.Sprintf("%s %s\n", now.UTC().Format(time.RFC3339), line)
	if t.bytes+len(rec) > t.cfg.MaxBytes {
		t.truncated = true
		return false
	}
	t.lines = append(t.lines, rec)
	t.bytes += len(rec)
	if t.cfg.File != "" {
		t.writeErr = ""
		if err := os.WriteFile(t.cfg.File, []byte(strings.Join(t.lines, "")), 0600); err != nil {
			t.writeErr = err.Error()
		}
	}
	return true
}

func (e *Engine) syncFlowTraceLocked() {
	cfg := e.activeConfigLocked().Flow.TraceOptions
	if cfg == nil {
		e.flowTrace = nil
		return
	}
	sig := fmt.Sprintf("%s|%s|%d|%d|%d", cfg.File, cfg.Match, cfg.Records, cfg.Duration, cfg.MaxBytes)
	if e.flowTrace != nil && e.flowTraceSig == sig {
		return
	}
	e.flowTrace = newFlowTracer(*cfg, e.now())
	e.flowTraceSig = sig
}

// RecordFlowTrace records one flow trace line if traceoptions are configured
// and within scope/count/duration/size limits.
func (e *Engine) RecordFlowTrace(line string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.syncFlowTraceLocked()
	if e.flowTrace != nil {
		e.flowTrace.record(line, e.now())
	}
}

func (e *Engine) recordFlowTraceLocked(line string) {
	if e.flowTrace != nil {
		e.flowTrace.record(line, e.now())
	}
}

func (e *Engine) showFlowTraceOptionsLocked() (string, error) {
	cfg := e.activeConfigLocked().Flow.TraceOptions
	if cfg == nil {
		return "Flow traceoptions: disabled\n", nil
	}
	e.syncFlowTraceLocked()
	var b strings.Builder
	b.WriteString("Flow traceoptions:\n")
	fmt.Fprintf(&b, "  file: %s\n  match: %s\n  records: %d\n  duration: %ds\n  max-size: %d\n",
		cfg.File, cfg.Match, cfg.Records, cfg.Duration, cfg.MaxBytes)
	records, bytes, truncated := 0, 0, false
	if e.flowTrace != nil {
		records = len(e.flowTrace.lines)
		bytes = e.flowTrace.bytes
		truncated = e.flowTrace.truncated
	}
	fmt.Fprintf(&b, "  captured: records=%d bytes=%d truncated=%v\n", records, bytes, truncated)
	if e.flowTrace != nil && e.flowTrace.writeErr != "" {
		fmt.Fprintf(&b, "  file-error: %s\n", e.flowTrace.writeErr)
	}
	if e.flowTrace != nil && len(e.flowTrace.lines) > 0 {
		b.WriteString(strings.Join(e.flowTrace.lines, ""))
	}
	return b.String(), nil
}

func (e *Engine) showDropStatisticsLocked() (string, error) {
	cfg := e.activeConfigLocked()
	counters, err := e.DP.Counters()
	if err != nil {
		return "", err
	}
	stats, _ := e.DP.ConntrackStats()
	var b strings.Builder
	b.WriteString("Flow drop statistics:\n")
	fmt.Fprintf(&b, "  default-drops: %d\n", counters[dataplane.DefaultDropComment])
	fmt.Fprintf(&b, "  session-limit-drops: %d\n", stats.TableFullDrops())
	fmt.Fprintf(&b, "  nat-translation-failures: %d\n", stats.TranslationFailures())
	var zoneKeys []string
	for k := range counters {
		if strings.HasPrefix(k, "zone:") {
			zoneKeys = append(zoneKeys, k)
		}
	}
	sort.Strings(zoneKeys)
	fmt.Fprintf(&b, "  zone-drops: %d\n", len(zoneKeys))
	for _, k := range zoneKeys {
		fmt.Fprintf(&b, "    %s: %d\n", k, counters[k])
	}
	fmt.Fprintf(&b, "  suricata-inline-drops: %d\n", e.SuricataVerdictDrops)
	fmt.Fprintf(&b, "  suricata-verdict-timeouts: %d failures: %d\n", e.SuricataVerdictTimeouts, e.SuricataVerdictFailures)
	if ds, ok := e.DP.(interface {
		DatapathStats() (dataplane.DatapathStats, error)
	}); ok {
		if st, err := ds.DatapathStats(); err == nil {
			fmt.Fprintf(&b, "  workers: %d shards: %d packets: %d lock-acquisitions: %d lock-waits: %d inline-drops: %d queue-drops: %d\n",
				st.Workers, st.Shards, st.Packets, st.LockAcquisitions, st.LockWaits, st.InlineDrops, st.InlineQueueDrops)
			if len(st.WorkerPackets) > 0 {
				workers := make([]int, 0, len(st.WorkerPackets))
				for w := range st.WorkerPackets {
					workers = append(workers, w)
				}
				sort.Ints(workers)
				for _, w := range workers {
					fmt.Fprintf(&b, "    worker %d packets: %d\n", w, st.WorkerPackets[w])
				}
			}
		}
	}
	_ = cfg
	return b.String(), nil
}
