package daemon

import (
	"bytes"
	"fmt"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/akam1o/arca-firewall/internal/config"
	"github.com/akam1o/arca-firewall/internal/routing"
)

func defaultWANProbe(cfg config.Config, link config.WANLink) error {
	if link.Probe == "" {
		return nil
	}
	linuxIf := link.Interface
	if ic := cfg.InterfaceConfigs[link.Interface]; ic != nil && ic.HostInterface != "" {
		linuxIf = ic.HostInterface
	} else if strings.HasPrefix(linuxIf, "host-") {
		linuxIf = strings.TrimPrefix(linuxIf, "host-")
	}
	args := []string{"-n", "-c", "1", "-W", strconv.Itoa(link.Timeout)}
	if link.Family() == 6 {
		args = append(args, "-6")
	}
	if linuxIf != "" {
		args = append(args, "-I", linuxIf)
	}
	args = append(args, link.Probe)
	cmd := exec.Command("ping", args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return fmt.Errorf("ping %s via %s: %v: %s", link.Probe, linuxIf, err, msg)
		}
		return fmt.Errorf("ping %s via %s: %v", link.Probe, linuxIf, err)
	}
	return nil
}

// PollWAN probes WAN links and updates effective PBR rules and default routes.
func (e *Engine) PollWAN() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.pollWANLocked()
}

func (e *Engine) pollWANLocked() {
	if e.WANMonitor == nil {
		e.WANMonitor = routing.NewWANMonitor()
	}
	cfg := e.activeConfigLocked()
	prober := e.WANProber
	if prober == nil {
		prober = func(link config.WANLink) error { return defaultWANProbe(cfg, link) }
	}
	changed := e.WANMonitor.Poll(cfg, e.now(), prober)
	pbr := e.WANMonitor.EffectivePolicyRoutes(cfg)
	wanRoutes := e.WANMonitor.RouteEntries(cfg)
	sig := routing.PolicyRouteSignature(pbr) + "|" + routing.RouteEntriesSignature(wanRoutes)
	if sig == "|" && e.lastWANSignature == "" {
		e.lastWANSignature = sig
		return
	}
	if !changed && sig == e.lastWANSignature {
		return
	}
	e.lastWANSignature = sig
	if err := e.DP.SyncPolicyRoutes(pbr); err != nil {
		e.WANError = err.Error()
		e.Logger.Printf("wan sync policy routes: %v", err)
	} else {
		e.WANError = ""
	}
	e.pollRoutingLocked()
}

func (e *Engine) showWANLocked() (string, error) {
	cfg := e.activeConfigLocked()
	if cfg.Routing == nil || (len(cfg.Routing.WANLinks) == 0 && len(cfg.Routing.PolicyBasedRoutes) == 0) {
		return "WAN: disabled\n", nil
	}
	if e.WANMonitor == nil {
		e.WANMonitor = routing.NewWANMonitor()
	}
	states := e.WANMonitor.States()
	var b strings.Builder
	up := 0
	for _, st := range states {
		if st.Healthy {
			up++
		}
	}
	fmt.Fprintf(&b, "WAN links: %d (up=%d)\n", len(states), up)
	if len(states) > 0 {
		w := tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "LINK\tINTERFACE\tGATEWAY\tTABLE\tPRIORITY\tSTATE\tPROBES\tFAILURES\tLAST-ERROR")
		for _, st := range states {
			state := "down"
			if st.Healthy {
				state = "up"
			}
			if st.Disabled {
				state = "disabled"
			}
			errText := st.LastError
			if errText == "" {
				errText = "-"
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%d\t%s\t%d\t%d\t%s\n",
				st.Name, st.Interface, st.Gateway, st.Table, st.Priority, state,
				st.Probes, st.Failures, errText)
		}
		w.Flush()
	}
	effective := e.WANMonitor.EffectivePolicyRoutes(cfg)
	fmt.Fprintf(&b, "Policy-based routes: configured=%d effective=%d\n", len(cfg.Routing.PolicyBasedRoutes), len(effective))
	if len(effective) > 0 {
		w := tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "RULE\tFROM-ZONE\tSOURCE\tDESTINATION\tPROTOCOL\tPORT\tWAN\tTABLE")
		for _, pr := range effective {
			from := pr.FromZone
			if from == "" {
				from = "any"
			}
			src := "any"
			if pr.Sources != nil {
				src = strings.Join(pr.Sources, ",")
				if src == "" {
					src = "none"
				}
			}
			dst := "any"
			if pr.Destinations != nil {
				dst = strings.Join(pr.Destinations, ",")
				if dst == "" {
					dst = "none"
				}
			}
			proto := pr.Protocol
			if proto == "" {
				proto = "any"
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%d\t%s\t%d\n",
				pr.Name, from, src, dst, proto, pr.DestinationPort, pr.WANLink, pr.Table)
		}
		w.Flush()
	}
	if e.WANError != "" {
		fmt.Fprintf(&b, "WAN error: %s\n", e.WANError)
	}
	return b.String(), nil
}

// WANStates returns a snapshot of WAN link health for status/metrics.
func (e *Engine) WANStates() []routing.WANState {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.WANMonitor == nil {
		return nil
	}
	states := e.WANMonitor.States()
	sort.Slice(states, func(i, j int) bool { return states[i].Name < states[j].Name })
	return states
}

// WANProbeTime returns a zero time helper retained for deterministic tests.
func WANProbeTime(now time.Time) time.Time { return now }
