"""Synthetic profile fixtures never leave the temporary directory."""
import copy
import hashlib
import io
import itertools
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest

sys.dont_write_bytecode = True
from validation_profiles import APPID_ANSWERED, APPID_API, APPID_DELTA, APPID_PLUGIN_STEPS, APPID_REFUSED, APPID_STANDBY, APPID_STEPS, DEVELOPMENT, JUNOS, LAB, LSYS, LSYS_PAIR, LSYS_PAIR_API, LSYS_PAIR_FLOWS, LSYS_STEPS, SUITES, collect, evaluate, expected_skips, load_gate, result  # noqa: E402

GATE = dict(revision=0, upgrade_from="1.1.0",
            tcp=dict(min_mbps={"0": 100, "1": 150, "2": 200}, max_drain_ms=50, min_cps=2000, max_p99_ms=10),
            recovery=dict(max_daemon_restart_ms=500, max_vpp_restart_ms=1000), ha=dict(max_failover_ms=4321))


def fixture(name, osid="12"):
    if name == "freeze":
        services = "services=vpp=active arca-firewall-vpp-ifaces=active arca-firewalld=active"
        return "\n".join([
            f"upgrade: version=1.1.0-1.debian{osid}->1.2.3-1.debian{osid} config_preserved=true {services}",
            "RESTORE v1.1.0 config=identical policy=loaded",
            "load: cli_pairs_ok=100 cli_pairs_failed=0",
            f"recovery: daemon_restart_ms=500 {services}",
            f"recovery: vpp_restart_ms=1000 {services}",
            *(f"TCP workers={w} bytes=100 Mbps={100 + 50 * w} drain_ms=50 connections=20 cps=2000 p99_ms=10 verified=200 active=201" for w in range(3)),
            f"downgrade: version=1.2.3-1.debian{osid}->1.1.0-1.debian{osid} config_preserved=true {services}",
        ])
    if name in ("routed", "bridged"):
        lines = ["--- PASS: TestVPPAPITraffic (1s)", "--- PASS: TestVPPSocketLive (1s)",
                 "CLI matches: {Workers:2 Shards:64 Sessions:2 SessionLimit:100000 NATFailures:0}",
                 "--- PASS: TestQoSConfigLive (1s)"]
        for ip in ("192.0.1.2", "2001:db8:1::2"):
            for label in ("permit", "blocked", "unblocked", "fenced", "renewed", "expired", "standalone", "default-deny"):
                rx = int(label in ("permit", "unblocked", "renewed", "standalone"))
                lines.append(f"probe {ip} {label} sent=1 received={rx} want={rx} VPP packets=1->2")
        if name == "routed":
            lines.append("Configuration generation: 1 (in-sync)")
            counters = " qos=[{Name:gold Packets:16 Bytes:736 Drops:0}]"
            lines[2] = "socket: " + lines[2] + counters
            lines.extend(["    vpp_traffic_test.go:272: sessions=[]" + counters, "--- PASS: TestQoSCommandLive (1s)"])
        else:
            lines.append("--- PASS: TestVPPBridgeSetupLive (1s)")
        return "\n".join(lines)
    if name == "writes":
        return "\n".join(["PASS: all nine arca-fw show commands"] + [f"--- PASS: TestVPP{t}Live (1s)" for t in ("Lease", "Blocks", "SessionDelta", "NATRules")] +
                         ["snat-full: ports=43200-43201 sent=4 received=3 drops=1 NAT failures=1 reused port=43200"])
    if name == "dhcp":
        return "--- PASS: TestDHCPv4EndToEndUDPDirectRelayRenewal (1s)\ndirect=192.0.2.100 relay=192.0.2.101 renewals=1 persisted=2\nDHCP VPP direct=6 relay=4 forwarded=4"
    if name == "ipsec":
        return "\n".join(f"IPSEC_PLAIN {phase} {family} sent=1 leaked={n} injected={n}{tail}"
                         for phase, n, tail in (("control", 1, ""), ("guarded", 0, " drops=2")) for family in ("ipv4", "ipv6"))
    if name == "ha":
        return "HA_SYNC active=current standby=current\nWitness a->b fenced=1 roundtrips=33 old_delta=0 elapsed_ms=4321"
    if name == "alarms":
        return """--- PASS: TestResourceAlarmsLive (1s)
WARNING sessions 16/20 (80%)
WARNING nat-ports 16/20 (80%)
CRITICAL sessions 19/20 (95%)
CRITICAL nat-ports 19/20 (95%)
No active resource alarms
Session index: inconsistent errors=3
NAT port ownership: inconsistent errors=1
IPS_ALARM WARNING buffers=52/64 queue=52/64
IPS_ALARM CRITICAL buffers=64/64 queue=64/64
IPS_ALARM clear buffers=0/64 queue=0/64
IPS_BUFFER held=0 bytes=0 resumed=0 denied=0 expired=0 cleared=64 drops=0"""
    if name == "ips":
        rows = ["IPS_RESULT " + json.dumps(dict(family=f, mode=m, packet=p, verdict=v,
                sent=1, received=int(v == "allow"), dropped=int(v == "deny")))
                for f, m, p, v in itertools.product(("ipv4", "ipv6"), ("routed", "bridged"),
                                                     ("udp", "syn"), ("allow", "deny"))]
        return "\n".join(rows + ["IPS_BUFFER held=0 bytes=0 resumed=4 denied=4 expired=0 cleared=0 drops=0"] * 2)
    if name == "junos-cli":
        flows = [f"{step}: sent={sent} received={rx} wire={rx} replies={rx} sources={[source] if source else []} "
                 f"expected received={rx} replies={rx} sources={[source] if source else []}" for step, sent, rx, source in JUNOS]
        return "\n".join(["DATAPATH workers=2 shards=64", "arca-firewalld version: 1.2.3"] +
                         [f"PASS {step}: done" for step in ("1", "2", "3", "3b", "4", "5", "6", "7")] + flows +
                         ["5 tcp: tcp connections=4 established=4 sources=['192.0.2.1'] expected source=192.0.2.1",
                          "4: rolled back 61 s after commit confirmed 1",
                          "6b: sessions from 192.0.2.1 before=24 after=0 closed with nat-address-removed=24",
                          "7c: dropped without an address=8 NAT failures=8 expected 8 and 8",
                          "PASS: Junos-style CLI (1-4) and source-nat interface (5-7) against the real daemon, "
                          "VPP and packets, workers=2"])
    if name == "logical-systems":
        flows = ([("nat", 8, 8, "10.11.2.77"), ("plain", 6, 6, "10.11.1.2"), ("more", 5, 5, ""), ("full", 5, 0, ""),
                  ("no route", 1, 0, "")] +
                 [(f"flow {i}", 2, 2, "") for i in range(46)] + [(f"refused {i}", 3, 0, "") for i in range(17)])
        return "\n".join(["DATAPATH workers=2 shards=64", "arca-firewalld version: 1.2.3"] +
                         [f"PASS {step}: done" for step in LSYS_STEPS] +
                         [f"{step}: data plane {counters} sessions listed" for step, counters in LSYS] +
                         [f"{step}: sent={sent} received={rx} wire={rx} replies={rx}" + (f" sources=['{source}']" if source else "") +
                          f" expected received={rx} replies={rx}" + (f" source={source}" if source else "")
                          for step, sent, rx, source in flows] +
                         ["plugin refused: ERR line 10: logical system reserves more than its maximum",
                          "plugin refused: ERR line 40: too many logical systems",
                          "PASS: logical systems against the real daemon, plugin and packets, workers=2"] +
                         ["HA_LSYS %s: a=%s b=%s" % (step, *({"root": [0] * 6, "LS1": ls1, "LS2": [0] * 6} for ls1 in nodes))
                          for step, *nodes in LSYS_PAIR] +
                         [f"HA_LSYS {step}: sent={sent} received={rx} replies={rx} expected={rx} through={node}"
                          for step, sent, rx, node in LSYS_PAIR_FLOWS] +
                         [f"HA_LSYS H3 binary API {step}: rows=1 sessions={before}->{after}" for step, before, after in LSYS_PAIR_API] +
                         ["HA_LSYS H8 election a->b fenced=1 elapsed_ms=3512.250",
                          "PASS: logical systems on an HA pair against two plugin processes, the HA managers and packets"])
    if name == "application-identification":
        def packets(part, delivered, last, refused):
            rows = [(f"{part}1 flow {i}", n, n) for i, n in enumerate(delivered)] + [(f"{part}2 refused {i}", 1, 0) for i in range(refused)]
            return [f"{step}: sent={sent} delivered={rx} dropped={sent - rx} expected delivered={rx} dropped={sent - rx}"
                    for step, sent, rx in rows + [(f"{part}3 last", last, last)]]
        plugin = (["DATAPATH workers=2 shards=64"] + packets("A", [7] * 34, 8, 44) + [f"PASS {step}: done" for step in APPID_PLUGIN_STEPS] +
                  ["A8 binary API applications: " + APPID_API[0][2]])
        return "\n".join(plugin + ["PASS A: routed sent=290 delivered=246 dropped=44 workers=2", "arca-firewalld version: 1.2.3"] +
                         [f"PASS {step}: done" for step in APPID_STEPS if step[0] == "B" and step != "B6"] +
                         [f"B exchange {i}: answered under policy {policy} as {application}"
                          for (policy, application), n in APPID_ANSWERED.items() for i in range(n)] +
                         [f"B exchange {i}: no answer{how}" for how, n in APPID_REFUSED.items() for i in range(n)] +
                         ["B5: rolled back 60 s after commit confirmed 1",
                          "PASS B6: shown; the log has a start line with policy and application for 32 sessions and none for 6 flows "
                          "that were refused",
                          "PASS B: exchanges=53 answered=32 refused=20 left-unidentified=1 through the daemon, the plugin and the "
                          "stacks of the peers",
                          "PASS: application identification against the plugin, the daemon, its CLI and packets, workers=2"] +
                         plugin + ["PASS A: bridged sent=290 delivered=246 dropped=44 workers=2",
                                   "PASS: application identification against the plugin and packets across a bridge domain, workers=2"] +
                         packets("H", [6] * 7, 10, 4) + [f"PASS {step}: done" for step in APPID_STEPS if step[0] == "H"] +
                         [f"{step} binary API applications: {sessions}" for step, _, sessions in APPID_API[1:]] +
                         [f"{step}: standby applications {applications}" for step, applications in APPID_STANDBY] +
                         [f"H3 {step} binary API delta rows={rows} sessions={sessions}" for step, rows, sessions in APPID_DELTA] +
                         ["HA_APPID H5 election a->b fenced=1 elapsed_ms=3512.250",
                          "PASS: application identification on an HA pair against two plugin processes, the HA managers and "
                          "packets: sent=56 delivered=52 dropped=4"])
    rate = int(name.split("-")[1])
    n = rate * 5
    return ("target=8192 tx=8192 rx=8192 missing=0 elapsed=1 pps=8192 oerrors=0 ierrors=0\n"
            f"target={rate} tx={n} rx={n} missing=0 elapsed=5 pps={rate} oerrors=0 ierrors=0\n"
            f"sessions=8192 packets={n+8192}\nPASS mode=v2 pps={rate}\ncommits=20 start=10000 end=300000\n"
            + "commit_ns=1234\n" * 20 + "--- PASS: TestCommitTrafficSavedLive (1s)\n"
            f"host-edge1 up rx packets {n+8192}\nhost-edge2 up tx packets {n+8192}\nRULE trust|untrust|filler1 8192")


class Profiles(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.sha = "a" * 40
        tests = dict(fail=0, skip=1, failed=[], skipped=[sorted(expected_skips("ci"))[0]], **{"pass": 5})
        self.dev = dict(product="arca-firewall", profile="development", checks_passed=True,
                        version="1.2.3", environment=dict(git_commit=self.sha, git_dirty=False),
                        checks=[result(k, "PASS") for k in DEVELOPMENT],
                        go_tests={"go-test": tests, "terraform-provider-tests": dict(tests, skip=0, skipped=[])})
        self.race = copy.deepcopy(tests)
        folder = self.root / "development-report"
        folder.mkdir()
        (folder / "race.sha").write_text(self.sha)
        self.digest = {}
        for osid, suite in SUITES.items():
            d = self.root / ("candidate-" + suite)
            d.mkdir()
            filename = f"arca-firewall_1.2.3-1.debian{osid}_amd64.deb"
            (d / filename).write_text(osid)
            self.digest[osid] = hashlib.sha256(osid.encode()).hexdigest()
            (d / "SHA256SUMS").write_text(f"{self.digest[osid]}  dist/{filename}")
            (d / "installed.sha").write_text(self.sha)
        self.measure()

    def log(self, name, osid, body=None):
        host = dict(hostname="lab" + osid, os=f"Debian GNU/Linux {osid} (test)", kernel="6.1.0", vpp="26.10-release")
        return "\n".join([f"LAB {self.sha} 1.2.3 debian{osid} {self.digest[osid]}", "LAB HOST " + json.dumps(host),
                          f"LAB START {name} 2026-01-02T03:04:05Z", "noise that the evidence file omits",
                          body or fixture(name, osid), f"LAB END {name} 2026-01-02T03:05:00Z", f"LAB PASS {name}", ""])

    def measure(self, edit=lambda name, osid, text: text, gate=GATE):
        """Stage raw logs as the lab leaves them and collect them as the measurer does."""
        logs = self.root / "lab"
        for osid in SUITES:
            (logs / osid).mkdir(parents=True, exist_ok=True)
            for name in LAB:
                (logs / osid / (name + ".log")).write_text(edit(name, osid, self.log(name, osid)))
        collect(self.root, logs, self.sha, "1.2.3", gate)
        self.lab = json.loads((self.root / "lab-evidence.json").read_text())

    def rejected(self, old, new, only="freeze"):
        with self.assertRaises(ValueError):
            self.measure(lambda name, osid, text: text.replace(old, new) if name == only else text)

    def passed(self, profile="release", dirty=False, gate=GATE):
        (self.root / "development-report/validation-report.json").write_text(json.dumps(self.dev))
        (self.root / "development-report/go-race.json").write_text(json.dumps(self.race))
        (self.root / "lab-evidence.json").write_text(json.dumps(self.lab))
        rows = evaluate(profile, [], self.root, "1.2.3", self.sha, dirty, gate)
        return all(r["status"] == "PASS" for r in rows)

    def test_freeze(self):
        for field in ("verified=200", "active=201", "workers=2", "debian12", "config=identical", "cli_pairs_failed=0"):
            self.rejected(field, "missing")

    def test_thresholds(self):
        self.assertTrue(self.passed())
        for path, limit in (("tcp min_mbps 0", 100.1), ("tcp min_mbps 1", 150.1), ("tcp min_mbps 2", 200.1),
                            ("tcp max_drain_ms", 49.9), ("tcp min_cps", 2000.1), ("tcp max_p99_ms", 9.9), ("ha max_failover_ms", 4320.9),
                            ("recovery max_daemon_restart_ms", 499), ("recovery max_vpp_restart_ms", 999)):
            gate = copy.deepcopy(GATE)
            *parents, key = path.split()
            node = gate
            for parent in parents:
                node = node[parent]
            node[key] = limit
            self.assertFalse(self.passed(gate=gate), path)
            node[key] = 0
            self.assertFalse(self.passed(gate=gate), path + " disabled")
        # The measurer cannot record a run that misses a threshold either.
        self.rejected("workers=2 bytes=100 Mbps=200", "workers=2 bytes=100 Mbps=199.9")
        self.rejected("Mbps=150 drain_ms=50", "Mbps=150 drain_ms=50.1")
        self.rejected("Mbps=150 drain_ms=50 ", "Mbps=150 ")
        self.rejected("cps=2000", "cps=1999")
        self.rejected("p99_ms=10", "p99_ms=10.1")
        self.rejected("daemon_restart_ms=500", "daemon_restart_ms=501")
        self.rejected("vpp_restart_ms=1000", "vpp_restart_ms=1001")
        self.rejected("elapsed_ms=4321", "elapsed_ms=4321.5", only="ha")

    def test_shipped_thresholds(self):
        gate = load_gate()
        self.assertEqual(set(gate["tcp"]["min_mbps"]), {"0", "1", "2"})
        broken = self.root / "gate.json"
        for field in ('"upgrade_from": "0.48"', '"min_cps": 0', '"max_failover_ms": "8000"'):
            key = field.split(":")[0]
            lines = [field + "," if line.strip().startswith(key) else line
                     for line in Path(__file__).with_name("release-gate.json").read_text().splitlines()]
            broken.write_text("\n".join(lines))
            with self.assertRaises(ValueError):
                load_gate(broken)

    def test_upgrade_origin(self):
        self.assertEqual(self.lab["12"]["upgrade_from"], "1.1.0")
        for origin in ("1.0.0", "1.2.3", "2.0.0", "1.1"):
            self.assertFalse(self.passed(gate=dict(GATE, upgrade_from=origin)), origin)
        self.lab["13"]["upgrade_from"] = "1.0.0"
        self.assertFalse(self.passed())
        for line in ("version=1.1.0-", "->1.1.0-", "RESTORE v1.1.0"):
            self.rejected(line, line.replace("1.1.0", "1.0.0"))
        # Only the published package of the origin counts, not a rebuild with a bare version.
        self.rejected("version=1.1.0-1.debian12->", "version=1.1.0->")
        self.rejected("->1.1.0-1.debian13 config", "->1.1.0 config")

    def test_inventory(self):
        self.assertIn("trex-128000", LAB)
        self.assertNotIn("trex-256000", LAB)
        self.assertTrue(self.passed())
        self.assertFalse(self.passed(dirty=True))
        for osid in SUITES:
            tests = self.lab[osid]["tests"]
            for name in LAB:
                row = tests.pop(name)
                self.assertFalse(self.passed())
                tests[name] = row
                for status in ("SKIP", "FAIL", "NOT RUN"):
                    row["status"] = status
                    self.assertFalse(self.passed())
                row["status"] = "PASS"
                kept = row["measurements"]
                row["measurements"] = ""
                self.assertFalse(self.passed())
                row["measurements"] = kept
        self.assertTrue(self.passed())
        self.rejected("rx=640000", "rx=639999", only="trex-128000")
        self.rejected("--- PASS: TestVPPNATRulesLive", "--- SKIP: TestVPPNATRulesLive", only="writes")
        self.rejected("sent=4 received=3 drops=1", "sent=4 received=4 drops=0", only="writes")
        self.rejected("guarded ipv6 sent=1 leaked=0", "guarded ipv6 sent=1 leaked=1", only="ipsec")
        self.rejected("control ipv4 sent=1 leaked=1", "control ipv4 sent=1 leaked=0", only="ipsec")
        for old, new in (("version: 1.2.3", "version: 1.2.2"), ("DATAPATH workers=2", "DATAPATH workers=0"),
                         ("PASS 3b: done", ""), ("packets, workers=2", "packets, workers=0"),
                         ("5 udp: sent=16 received=16 wire=16", "5 udp: sent=16 received=16 wire=15"),
                         ("6b same 5-tuples again: sent=16 received=16 wire=16 replies=16 sources=['192.0.2.9']",
                          "6b same 5-tuples again: sent=16 received=16 wire=16 replies=16 sources=['192.0.2.1']"),
                         ("6e link down: sent=4 received=0 wire=0", "6e link down: sent=4 received=0 wire=4"),
                         ("7c interface rule without an address: sent=8 received=0", "7c interface rule without an address: sent=8 received=1"),
                         ("established=4", "established=3"), ("rolled back 61 s", "rolled back 12 s"),
                         ("before=24 after=0", "before=24 after=1"), ("nat-address-removed=24", "nat-address-removed=23"),
                         ("dropped without an address=8", "dropped without an address=7")):
            self.rejected(old, new, only="junos-cli")
        for old, new in (("version: 1.2.3", "version: 1.2.2"), ("DATAPATH workers=2", "DATAPATH workers=1"),
                         ("PASS B3b: done", ""), ("packets, workers=2", "packets, workers=4"),
                         ("flow 7: sent=2 received=2 wire=2", "flow 7: sent=2 received=2 wire=1"),
                         ("flow 7: sent=2 received=2 wire=2 replies=2 expected received=2 replies=2\n", ""),
                         ("refused 3: sent=3 received=0 wire=0 replies=0 expected received=0",
                          "refused 3: sent=3 received=3 wire=3 replies=3 expected received=3"),
                         ("nat: sent=8 received=8 wire=8 replies=8 sources=['10.11.2.77'] expected received=8 replies=8 source=10.11.2.77",
                          "nat: sent=8 received=8 wire=8 replies=8 sources=['10.11.1.2'] expected received=8 replies=8 source=10.11.1.2"),
                         ("'LS2': [0, 0, 0, 0, 0, 4]}", "'LS2': [0, 0, 0, 0, 0, 3]}"),
                         ("'LS1': [12, 14, 0, 2, 2, 2]} sessions", "'LS1': [13, 14, 0, 2, 2, 2]} sessions"),
                         ("too many logical systems", "accepted"), ("PASS H7: done", ""),
                         # The standby counts a synchronized session twice, or in another system.
                         ("HA_LSYS H2 snapshot again: a={'root': [0, 0, 0, 0, 0, 0], 'LS1': [3, 4, 0, 0, 0, 0], 'LS2': [0, 0, 0, 0, 0, 0]} "
                          "b={'root': [0, 0, 0, 0, 0, 0], 'LS1': [3, 4,",
                          "HA_LSYS H2 snapshot again: a={'root': [0, 0, 0, 0, 0, 0], 'LS1': [3, 4, 0, 0, 0, 0], 'LS2': [0, 0, 0, 0, 0, 0]} "
                          "b={'root': [0, 0, 0, 0, 0, 0], 'LS1': [6, 4,"),
                         ("HA_LSYS H3: a={'root': [0, 0, 0, 0, 0, 0], 'LS1': [4, 4, 0, 0, 0, 0], 'LS2': [0, 0, 0, 0, 0, 0]} "
                          "b={'root': [0, 0, 0, 0, 0, 0], 'LS1': [4, 4, 0, 0, 0, 0]",
                          "HA_LSYS H3: a={'root': [0, 0, 0, 0, 0, 0], 'LS1': [4, 4, 0, 0, 0, 0], 'LS2': [0, 0, 0, 0, 0, 0]} "
                          "b={'root': [4, 0, 0, 0, 0, 0], 'LS1': [0, 4, 0, 0, 0, 0]"),
                         # The new active node admits a flow over the maximum, or the fenced node forwards.
                         ("H4 new flows over the maximum: sent=2 received=0 replies=0 expected=0",
                          "H4 new flows over the maximum: sent=2 received=2 replies=2 expected=2"),
                         ("H6 both fenced: sent=1 received=0 replies=0 expected=0", "H6 both fenced: sent=1 received=1 replies=1 expected=1"),
                         ("H8 established: sent=4 received=4 replies=4 expected=4 through=b",
                          "H8 established: sent=4 received=4 replies=4 expected=4 through=a"),
                         ("binary API repeat: rows=1 sessions=4->4", "binary API repeat: rows=1 sessions=4->5"),
                         ("HA_LSYS H3 binary API remove: rows=1 sessions=4->3\n", ""),
                         ("elapsed_ms=3512.250", "elapsed_ms=4321.001"),
                         ("HA_LSYS H8 election", "HA_LSYS H9 unchecked: a=1\nHA_LSYS H8 election"),
                         ("against two plugin processes, the HA managers and packets", "against two plugin processes and packets")):
            self.rejected(old, new, only="logical-systems")
        for old, new in (("version: 1.2.3", "version: 1.2.2"), ("DATAPATH workers=2", "DATAPATH workers=1"),
                         ("PASS B4 rollback: done", ""), ("PASS H5: done", ""), ("packets, workers=2", "packets, workers=0"),
                         # The bridged run is missing, or a step of it.
                         ("PASS A: bridged sent=290 delivered=246", "PASS A: routed sent=290 delivered=246"),
                         ("PASS A3 ipv6: done\nPASS A4 ipv6: done\nPASS A5 ipv6: done\nPASS A6 ipv6: done\nPASS A7 ipv6: done\n"
                          "PASS A8: done\nA8 binary API applications: sessions=5 identifying=1 junos:DNS=1 junos:HTTP=1 junos:UNKNOWN=1 "
                          "none=1\nPASS A: bridged",
                          "PASS A4 ipv6: done\nPASS A5 ipv6: done\nPASS A6 ipv6: done\nPASS A7 ipv6: done\n"
                          "PASS A8: done\nA8 binary API applications: sessions=5 identifying=1 junos:DNS=1 junos:HTTP=1 junos:UNKNOWN=1 "
                          "none=1\nPASS A: bridged"),
                         # A packet passed that was to be dropped, or the other way round.
                         ("A2 refused 7: sent=1 delivered=0 dropped=1 expected delivered=0 dropped=1",
                          "A2 refused 7: sent=1 delivered=1 dropped=0 expected delivered=0 dropped=1"),
                         ("A2 refused 7: sent=1 delivered=0 dropped=1 expected delivered=0 dropped=1",
                          "A2 refused 7: sent=1 delivered=1 dropped=0 expected delivered=1 dropped=0"),
                         ("H1 flow 3: sent=6 delivered=6 dropped=0 expected delivered=6 dropped=0",
                          "H1 flow 3: sent=6 delivered=5 dropped=1 expected delivered=5 dropped=1"),
                         ("H2 refused 0: sent=1 delivered=0 dropped=1 expected delivered=0 dropped=1\n", ""),
                         # An exchange ran under another policy or application, or was answered where it must not be.
                         ("B exchange 0: answered under policy all as junos:UNKNOWN", "B exchange 0: answered under policy web as junos:UNKNOWN"),
                         ("B exchange 0: answered under policy shell as junos:SSH", "B exchange 0: answered under policy shell as junos:UNKNOWN"),
                         ("B exchange 2: no answer on an open connection", "B exchange 2: answered under policy web as junos:SSL"),
                         ("B exchange 5: no answer, the connection did not open\n", ""),
                         ("answered=32 refused=20 left-unidentified=1", "answered=33 refused=20 left-unidentified=0"),
                         ("for 32 sessions and none for 6 flows", "for 31 sessions and none for 6 flows"),
                         ("rolled back 60 s", "rolled back 12 s"),
                         # The standby holds another application, or a session it was not given.
                         ("H3 delta: standby applications 20001=junos:HTTP", "H3 delta: standby applications 20001=junos:SSL"),
                         ("H4 established: standby applications 20001=junos:HTTP 20002=junos:SSL",
                          "H4 established: standby applications 20001=junos:HTTP 20002=junos:UNKNOWN"),
                         ("H5 synchronized by the managers: standby applications 20010=junos:HTTP 20012=junos:DNS",
                          "H5 synchronized by the managers: standby applications 20010=junos:HTTP 20011=junos:UNKNOWN 20012=junos:DNS"),
                         ("H3 binary API applications: sessions=6 junos:DNS=1 junos:HTTP=1 junos:SSL=2",
                          "H3 binary API applications: sessions=6 junos:DNS=1 junos:HTTP=2 junos:SSL=1"),
                         ("H3 repeat binary API delta rows=1 sessions=6", "H3 repeat binary API delta rows=1 sessions=7"),
                         ("H3 remove binary API delta rows=1 sessions=5\n", ""),
                         ("elapsed_ms=3512.250", "elapsed_ms=4321.001"),
                         ("HA_APPID H5 election", "HA_APPID H6 unchecked: a=1\nHA_APPID H5 election"),
                         ("H5 established: standby", "H6 unchecked: standby applications 1=junos:HTTP\nH5 established: standby"),
                         ("against two plugin processes, the HA managers and packets", "against two plugin processes and packets")):
            self.rejected(old, new, only="application-identification")
        self.assertTrue(self.passed("ci"))

    def test_identity(self):
        for key in ("commit", "version", "deb_sha256", "debian", "upgrade_from"):
            old = self.lab["13"][key]
            self.lab["13"][key] = "wrong"
            self.assertFalse(self.passed())
            self.lab["13"][key] = old
        self.dev["checks"].pop()
        self.assertFalse(self.passed())
        self.assertFalse(self.passed("ci"))

    def test_raw_logs(self):
        """Evidence must be exactly what the bundled raw logs produce."""
        test = self.lab["12"]["tests"]["freeze"]
        self.assertNotIn("noise", test["measurements"])
        for key, value in (("log_sha256", "0" * 64), ("started", "2026-01-01T00:00:00Z"),
                           ("finished", "2026-01-03T00:00:00Z"), ("host", dict(test["host"], hostname="other")),
                           ("measurements", test["measurements"].replace("Mbps=200", "Mbps=900"))):
            old, test[key] = test[key], value
            self.assertFalse(self.passed(), key)
            test[key] = old
        self.assertTrue(self.passed())
        bundle = self.root / "lab-logs.tar.gz"
        good = bundle.read_bytes()

        def rewrite(change):
            with tarfile.open(fileobj=io.BytesIO(good), mode="r:gz") as old, tarfile.open(bundle, "w:gz") as new:
                for member in old:
                    data = change(member, old.extractfile(member).read())
                    if data is not None:
                        member.size = len(data)
                        new.addfile(member, io.BytesIO(data))

        rewrite(lambda member, data: data + b"edited\n" if member.name == "13/ha.log" else data)
        self.assertFalse(self.passed())
        rewrite(lambda member, data: None if member.name == "12/dhcp.log" else data)
        self.assertFalse(self.passed())
        bundle.write_bytes(good[:100])
        self.assertFalse(self.passed())
        bundle.unlink()
        self.assertFalse(self.passed())
        self.assertTrue(self.passed("ci"))
        bundle.write_bytes(good)
        self.assertTrue(self.passed())

    def test_lab_record(self):
        self.rejected("Debian GNU/Linux 12", "Debian GNU/Linux 13")
        self.rejected('"vpp": "26.10', '"vpp": "25.10')
        self.rejected("LAB END freeze 2026-01-02T03:05:00Z", "LAB END freeze 2026-01-02T03:04:04Z")
        self.rejected("LAB START freeze", "LAB START other")
        self.rejected("LAB PASS freeze", "")
        self.rejected("a" * 40, "b" * 40)
        self.rejected("noise", "--- SKIP: TestExample (0.00s)")

    def test_ci(self):
        self.assertTrue(self.passed("ci"))
        for path in ("development-report/race.sha", "candidate-trixie/installed.sha", "candidate-bookworm/SHA256SUMS"):
            file = self.root / path
            data = file.read_bytes()
            file.unlink()
            self.assertFalse(self.passed("ci"))
            self.assertFalse(self.passed())
            file.write_bytes(data)

    def test_go_results(self):
        """ci and release refuse Go runs with a failure, an undeclared skip or no per-test record."""
        runs = (self.dev["go_tests"]["go-test"], self.dev["go_tests"]["terraform-provider-tests"], self.race)
        for run in runs:
            for change in (dict(skipped=run["skipped"] + ["example.com/m.TestUndeclared"], skip=run["skip"] + 1),
                           dict(fail=1, failed=["example.com/m.TestBroken"]), {"pass": 0}, dict(skip=7)):
                old = dict(run)
                run.update(change)
                self.assertFalse(self.passed("ci"), change)
                self.assertFalse(self.passed(), change)
                run.clear()
                run.update(old)
        self.assertTrue(self.passed("ci"))
        del self.dev["go_tests"]
        self.assertFalse(self.passed("ci"))

    def test_go_runner(self):
        """The runner fails on FAIL and on undeclared SKIP, and names every skipped test."""
        package = sorted(expected_skips("development"))[0].rsplit(".", 1)[0]
        declared = sorted(name for name in expected_skips("development") if name.startswith(package + "."))
        skips = [("skip", package, name.rsplit(".", 1)[1]) for name in declared]
        fake = self.root / "go"

        def run(*events):
            lines = [json.dumps(dict(Action=a, Package=p, Test=t)) for a, p, t in events]
            fake.write_text("#!/bin/sh\ncat <<'JSON'\n" + "\n".join(lines) + "\nJSON\n")
            fake.chmod(0o755)
            proc = subprocess.run([sys.executable, Path(__file__).with_name("go-test-report.py"), "--go", fake,
                                   "--profile", "development", "--summary", self.root / "summary.json", "--", "./..."],
                                  capture_output=True, text=True)
            return proc.returncode, json.loads((self.root / "summary.json").read_text()), proc.stdout

        code, summary, out = run(("pass", package, "TestA"), *skips)
        self.assertEqual((code, summary["pass"], summary["fail"], summary["skipped"]), (0, 1, 0, declared))
        for name in declared:
            self.assertIn("SKIP (declared) " + name, out)
        code, summary, out = run(("pass", package, "TestA"), *skips, ("skip", package, "TestNew"))
        self.assertNotEqual(code, 0)
        self.assertEqual(summary["unexpected_skips"], [package + ".TestNew"])
        self.assertIn("SKIP (unexpected) " + package + ".TestNew", out)
        code, summary, _ = run(("pass", package, "TestA"), ("fail", package, "TestB"), *skips)
        self.assertNotEqual(code, 0)
        self.assertEqual(summary["failed"], [package + ".TestB"])
        # A declared skip must name a test that still exists in a package that ran.
        code, summary, _ = run(("pass", package, "TestA"), *skips[1:])
        self.assertNotEqual(code, 0)
        self.assertIn("declared skip names no test: " + declared[0], summary["reason"])
        self.assertNotEqual(run(("skip", "example.com/empty", None))[0], 0)

    def test_signing_guard(self):
        self.assertTrue(self.passed())
        for path in self.root.glob("candidate-*/*.deb"):
            (self.root / path.name).write_bytes(path.read_bytes())
        rows = evaluate("release", [], self.root, "1.2.3", self.sha, False, GATE)
        report = dict(self.dev, profile="release", checks=rows, release_ready=True)
        script = Path(__file__).with_name("check-release-assets.py")
        gate = self.root / "gate.json"
        gate.write_text(json.dumps(GATE))

        def allowed():
            (self.root / "validation-report.json").write_text(json.dumps(report))
            return subprocess.run([sys.executable, script, self.root, "1.2.3", self.sha, gate],
                                  capture_output=True).returncode == 0

        self.assertTrue(allowed())
        for status in ("SKIP", "NOT RUN", "FAIL"):
            rows[-1]["status"] = status
            self.assertFalse(allowed())
        rows[-1]["status"] = "PASS"
        self.assertTrue(allowed())
        bundle = self.root / "lab-logs.tar.gz"
        good = bundle.read_bytes()
        bundle.unlink()
        self.assertFalse(allowed())
        bundle.write_bytes(good)
        gate.write_text(json.dumps(dict(GATE, ha=dict(max_failover_ms=1000))))
        self.assertFalse(allowed())
        gate.write_text(json.dumps(GATE))
        rows.pop()
        self.assertFalse(allowed())

    def test_missing_evidence_blocks_cli(self):
        script = Path(__file__).with_name("release-validation.sh")
        for profile in ("ci", "release"):
            proc = subprocess.run([str(script), "--profile", profile, "--report-dir", self.root,
                                   "--evidence-dir", self.root / "absent"], capture_output=True)
            self.assertEqual(proc.returncode, 1)
            report = json.loads((self.root / "validation-report.json").read_text())
            self.assertFalse(report["release_ready"])
            self.assertFalse(report["checks_passed"])
            self.assertTrue(report["blocking"])


if __name__ == "__main__":
    unittest.main()
