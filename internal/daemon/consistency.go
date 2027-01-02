package daemon

import (
	"fmt"
	"strings"

	"github.com/akam1o/arca-firewall/internal/config"
	"github.com/akam1o/arca-firewall/internal/dataplane"
)

type consistencyBackend interface {
	Consistency(config.Config) (dataplane.Consistency, error)
}

func (e *Engine) consistencyLocked(alarms bool) (string, error) {
	dp, ok := e.DP.(consistencyBackend)
	if !ok {
		return "", fmt.Errorf("dataplane consistency unavailable on this backend")
	}
	c, err := dp.Consistency(e.activeConfigLocked())
	if err != nil {
		return "", err
	}
	if alarms {
		return resourceAlarms(c)
	}
	ha := "disabled"
	if e.HASyncState != nil {
		ha = e.HASyncState()
	} else if e.HAStatus != nil {
		if _, enabled, _ := e.HAStatus(); enabled {
			ha = "unknown"
		}
	}
	state := "in-sync"
	if !c.Matches {
		state = "drift"
	}
	if c.Generation == 0 {
		state = "unloaded"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Configuration generation: %d (%s)\n", c.Generation, state)
	for _, check := range []struct {
		name   string
		errors uint32
	}{
		{"Session index", c.IndexErrors}, {"NAT port ownership", c.NATErrors}, {"IPS queue", c.IPSErrors},
	} {
		status := "ok"
		if check.errors != 0 {
			status = "inconsistent"
		}
		fmt.Fprintf(&b, "%s: %s errors=%d\n", check.name, status, check.errors)
	}
	fmt.Fprintf(&b, "HA sync: %s\nSessions: %d/%d\nNAT claims: %d peak=%d/%d\nIPS peak: buffers=%d/%d queue=%d/%d\n",
		ha, c.Sessions.Used, c.Sessions.Limit, c.Claims, c.NAT.Used, c.NAT.Limit, c.Buffers.Used, c.Buffers.Limit, c.Queue.Used, c.Queue.Limit)
	return b.String(), nil
}

func resourceAlarms(c dataplane.Consistency) (string, error) {
	if c.Generation == 0 {
		return "", fmt.Errorf("no active VPP configuration")
	}
	var b strings.Builder
	for _, r := range []struct {
		name  string
		usage dataplane.Usage
	}{
		{"sessions", c.Sessions}, {"nat-ports", c.NAT}, {"ips-buffers", c.Buffers}, {"ips-queue", c.Queue},
	} {
		u := r.usage
		if u.Limit == 0 {
			return "", fmt.Errorf("unknown capacity for %s", r.name)
		}
		pct := uint64(u.Used) * 100 / uint64(u.Limit)
		if pct < 80 {
			continue
		}
		level := "WARNING"
		if pct >= 95 {
			level = "CRITICAL"
		}
		fmt.Fprintf(&b, "%s %s %d/%d (%d%%)\n", level, r.name, u.Used, u.Limit, pct)
	}
	if b.Len() == 0 {
		return "No active resource alarms\n", nil
	}
	return b.String(), nil
}
