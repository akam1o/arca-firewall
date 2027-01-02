package daemon

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/akam1o/arca-firewall/internal/config"
	"github.com/akam1o/arca-firewall/internal/suricata"
)

// syncVerdictServerLocked starts, restarts or stops the synchronous inline
// verdict Unix socket server according to the active Suricata configuration.
func (e *Engine) syncVerdictServerLocked() {
	cfg := e.activeConfigLocked()
	want := cfg.Suricata.Enabled && cfg.Suricata.Mode == config.SuricataModeInline && cfg.Suricata.VerdictSocket != ""
	sig := ""
	if want {
		timeout := cfg.Suricata.InspectionTimeout
		if timeout <= 0 {
			timeout = config.DefaultSuricata().InspectionTimeout
		}
		sig = fmt.Sprintf("%s|%d", cfg.Suricata.VerdictSocket, timeout)
	}
	if sig == e.verdictServerSig && e.SuricataVerdictServer != nil {
		return
	}
	if e.SuricataVerdictServer != nil {
		_ = e.SuricataVerdictServer.Close()
		e.SuricataVerdictServer = nil
	}
	e.verdictServerSig = ""
	if !want {
		return
	}
	timeout := time.Duration(cfg.Suricata.InspectionTimeout) * time.Millisecond
	if timeout <= 0 {
		timeout = time.Duration(config.DefaultSuricata().InspectionTimeout) * time.Millisecond
	}
	srv := suricata.NewVerdictServer(cfg.Suricata.VerdictSocket, timeout, e.handleInlineVerdict, e.Logger)
	if err := srv.Start(); err != nil {
		e.Logger.Printf("suricata inline verdict server: %v", err)
		return
	}
	e.SuricataVerdictServer = srv
	e.verdictServerSig = sig
	e.Logger.Printf("suricata inline verdict server listening on %s", cfg.Suricata.VerdictSocket)
}

func (e *Engine) policyInspectsLocked(cfg config.Config, ruleKey string) bool {
	for _, p := range cfg.Policies {
		if p.CommentKey() == ruleKey && p.Inspect && p.Action == "permit" && !p.Inactive {
			return true
		}
	}
	return false
}

func (e *Engine) recordInlineVerdict(verdict suricata.Verdict, failed, timedOut bool, latency time.Duration) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if latency < 0 {
		latency = 0
	}
	ms := float64(latency) / float64(time.Millisecond)
	e.SuricataVerdictLatencyLastMs = ms
	if ms > e.SuricataVerdictLatencyMaxMs {
		e.SuricataVerdictLatencyMaxMs = ms
	}
	e.SuricataVerdictRequests++
	if failed {
		e.SuricataVerdictFailures++
	}
	if timedOut {
		e.SuricataVerdictTimeouts++
	}
	if verdict == suricata.VerdictDrop {
		e.SuricataVerdictDrops++
	} else {
		e.SuricataVerdictAllows++
	}
}

// handleInlineVerdict evaluates a synchronous request from the VPP plugin.
// It enforces that the matched policy is inspect-enabled and applies the
// configured timeout and failure policy around the evaluator.
func (e *Engine) handleInlineVerdict(ctx context.Context, req suricata.VerdictRequest) suricata.Verdict {
	e.mu.Lock()
	cfg := e.activeConfigLocked()
	enabled := cfg.Suricata.Enabled && cfg.Suricata.Mode == config.SuricataModeInline
	inspected := enabled && e.policyInspectsLocked(cfg, req.Rule)
	evaluator := e.VerdictEvaluator
	if evaluator == nil && enabled && cfg.Suricata.VerdictCommand != "" {
		evaluator = suricata.CommandEvaluator{Path: cfg.Suricata.VerdictCommand}
	}
	failureDrop := cfg.Suricata.EffectiveFailurePolicy() == config.SuricataFailureDrop
	timeout := time.Duration(cfg.Suricata.InspectionTimeout) * time.Millisecond
	if timeout <= 0 {
		timeout = time.Duration(config.DefaultSuricata().InspectionTimeout) * time.Millisecond
	}
	e.mu.Unlock()
	if !inspected {
		return suricata.VerdictAllow
	}
	failureVerdict := suricata.VerdictAllow
	if failureDrop {
		failureVerdict = suricata.VerdictDrop
	}
	start := time.Now()
	if evaluator == nil {
		e.recordInlineVerdict(suricata.VerdictAllow, false, false, time.Since(start))
		return suricata.VerdictAllow
	}
	evalCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	verdict, err := evaluator.Evaluate(evalCtx, req)
	if err != nil {
		timedOut := errors.Is(err, context.DeadlineExceeded) || errors.Is(evalCtx.Err(), context.DeadlineExceeded)
		e.recordInlineVerdict(failureVerdict, true, timedOut, time.Since(start))
		e.Logger.Printf("suricata inline verdict %s %s:%d -> %s:%d rule=%s failed: %v (policy=%s)",
			req.Proto, req.Src, req.SrcPort, req.Dst, req.DstPort, req.Rule, err, failureVerdict)
		return failureVerdict
	}
	if verdict != suricata.VerdictAllow && verdict != suricata.VerdictDrop {
		e.recordInlineVerdict(failureVerdict, true, false, time.Since(start))
		e.Logger.Printf("suricata inline verdict %s %s:%d -> %s:%d rule=%s returned invalid verdict %q (policy=%s)",
			req.Proto, req.Src, req.SrcPort, req.Dst, req.DstPort, req.Rule, verdict, failureVerdict)
		return failureVerdict
	}
	e.recordInlineVerdict(verdict, false, false, time.Since(start))
	return verdict
}
