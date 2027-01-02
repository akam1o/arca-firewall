package daemon

import (
	"encoding/xml"
	"fmt"
	"strings"

	"github.com/akam1o/arca-firewall/internal/config"
	"github.com/akam1o/arca-firewall/internal/dataplane"
)

func (e *Engine) capabilitiesLocked(cfg config.Config, all bool) []dataplane.Capability {
	var rows []dataplane.Capability
	if dp, ok := e.DP.(interface {
		Capabilities(config.Config, bool) []dataplane.Capability
	}); ok {
		rows = dp.Capabilities(cfg, all)
	} else if all {
		rows = append(rows, dataplane.Capability{Name: "VPP", Setting: "security policies", Reason: "backend does not expose VPP probes"})
	}
	required := cfg.Suricata.Enabled && cfg.Suricata.Mode == config.SuricataModeInline
	if all || required {
		cfg.Suricata.Enabled = true
		cfg.Suricata.Mode = config.SuricataModeInline
		row := dataplane.Capability{Name: "Inline IPS", Setting: "suricata verdict-command", Required: required, Available: true, Reason: "evaluator executable"}
		if e.VerdictEvaluator != nil {
			row.Reason = "in-process evaluator registered"
		}
		if err := e.validateInlineEvaluatorLocked(cfg); err != nil {
			row.Available = false
			row.Reason = err.Error()
			if all {
				row.Reason = "evaluator missing or not executable"
			}
		}
		rows = append(rows, row)
	}
	return rows
}

func (e *Engine) WebCapabilities() []dataplane.Capability {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.capabilitiesLocked(e.activeConfigLocked(), true)
}

func (e *Engine) showCapabilitiesLocked(mode, format string) (string, error) {
	cfg := e.activeConfigLocked()
	if mode == "configure" {
		cfg = e.Candidate
	}
	rows := e.capabilitiesLocked(cfg, true)
	if format == "xml" {
		return formatStructured(struct {
			XMLName xml.Name               `xml:"capabilities"`
			Rows    []dataplane.Capability `xml:"capability"`
		}{Rows: rows}, "capabilities", "capability", format)
	}
	if format == "json" {
		return formatStructured(rows, "capabilities", "capability", format)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%-14s %-12s %-9s %-36s %s\n", "Feature", "Status", "Required", "Setting", "Reason")
	for _, r := range rows {
		status := "unavailable"
		if r.Available {
			status = "available"
		}
		fmt.Fprintf(&b, "%-14s %-12s %-9t %-36s %s\n", r.Name, status, r.Required, r.Setting, r.Reason)
	}
	return b.String(), nil
}
