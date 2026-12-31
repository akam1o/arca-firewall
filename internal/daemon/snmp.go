package daemon

import (
	"github.com/akam1o/arca-firewall/internal/dataplane"
	"github.com/akam1o/arca-firewall/internal/snmp"
)

const snmpOIDPrefix = "1.3.6.1.4.1.32473"

// SNMPData returns the current monitoring values exposed by the SNMPv3 agent.
// Values mirror the CLI/status and metrics counters.
func (e *Engine) SNMPData() map[string]snmp.Value {
	e.mu.Lock()
	defer e.mu.Unlock()
	cfg := e.activeConfigLocked()
	hostname := cfg.Hostname
	if hostname == "" {
		hostname = "arca-firewall"
	}
	version := e.Version
	if version == "" {
		version = "dev"
	}
	haEnabled, haActive := uint64(0), uint64(0)
	if e.HAStatus != nil {
		_, enabled, active := e.HAStatus()
		if enabled {
			haEnabled = 1
		}
		if active {
			haActive = 1
		}
	}
	counters, _ := e.DP.Counters()
	var stats = struct {
		Active, Limit                   int
		DefaultDrops, SessionLimitDrops uint64
		NATFailures                     uint64
	}{}
	stats.DefaultDrops = counters[dataplane.DefaultDropComment]
	if st, err := e.DP.ConntrackStats(); err == nil {
		stats.Active = st.Count
		stats.Limit = st.Max
		stats.SessionLimitDrops = st.TableFullDrops()
		stats.NATFailures = st.TranslationFailures()
	}
	return map[string]snmp.Value{
		snmpOIDPrefix + ".1.1.0": snmp.StringValue("arca-firewall"),
		snmpOIDPrefix + ".1.2.0": snmp.StringValue(hostname),
		snmpOIDPrefix + ".1.3.0": snmp.StringValue(version),
		snmpOIDPrefix + ".1.4.0": snmp.Gauge32Value(haEnabled),
		snmpOIDPrefix + ".1.5.0": snmp.Gauge32Value(haActive),
		snmpOIDPrefix + ".2.1.0": snmp.Gauge32Value(uint64(stats.Active)),
		snmpOIDPrefix + ".2.2.0": snmp.Gauge32Value(uint64(stats.Limit)),
		snmpOIDPrefix + ".2.3.0": snmp.Counter64Value(stats.DefaultDrops),
		snmpOIDPrefix + ".2.4.0": snmp.Counter64Value(stats.SessionLimitDrops),
		snmpOIDPrefix + ".2.5.0": snmp.Counter64Value(stats.NATFailures),
		snmpOIDPrefix + ".2.6.0": snmp.Gauge32Value(uint64(len(cfg.Policies))),
		snmpOIDPrefix + ".2.7.0": snmp.Gauge32Value(uint64(len(cfg.Zones))),
		snmpOIDPrefix + ".2.8.0": snmp.Gauge32Value(uint64(len(e.RouteTable.Entries()))),
	}
}

func (e *Engine) syncSNMPLocked() {
	if e.snmpAgent == nil {
		return
	}
	if err := e.snmpAgent.Update(e.Committed.SNMP, e.SNMPData); err != nil {
		e.Logger.Printf("SNMP agent update: %v", err)
	}
}

// Close releases background services owned by the engine.
func (e *Engine) Close() {
	e.mu.Lock()
	agent := e.snmpAgent
	verdictServer := e.SuricataVerdictServer
	e.SuricataVerdictServer = nil
	e.mu.Unlock()
	if agent != nil {
		agent.Close()
	}
	if verdictServer != nil {
		_ = verdictServer.Close()
	}
}
