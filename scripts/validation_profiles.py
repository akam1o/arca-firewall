"""Fail-closed profile aggregation. CI receipts come from this workflow's jobs."""
from collections import Counter
from datetime import datetime
import hashlib
import io
import json
import math
from pathlib import Path
import re
import runpy
import sys
import tarfile
import zlib

DEVELOPMENT = """go-test go-vet gofmt-check git-diff-check shell-syntax
cross-build-linux-amd64 terraform-provider-tests ansible-py-compile
license-review sbom-generate cli-consistency""".split()
SUITES = {"12": "bookworm", "13": "trixie"}
LAB = ("routed", "bridged", "writes", "ips", "dhcp", "ipsec", "ha", "alarms", "junos-cli", "logical-systems",
       "application-identification", "freeze", "trex-128000")
IPS = runpy.run_path(str(Path(__file__).with_name("check-ips-delivery.py")))["check"]
SERVICES = "services=vpp=active arca-firewall-vpp-ifaces=active arca-firewalld=active *"
STAMP = r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ"
# application-identification-live.py: the steps of the daemon and of the HA pair, and those of the plugin, which
# run once routed and once across a bridge domain.
APPID_STEPS = ("B1", "B2", "B3", "B4", "B4 rollback", "B5", "B6", "H1", "H2", "H3", "H4", "H5")
APPID_PLUGIN_STEPS = tuple(f"A{n} {ip}" for ip in ("ipv4", "ipv6") for n in range(1, 8)) + ("A8",)
LSYS_STEPS = ("A1", "A2", "A3", "A4", "A5", "B1", "B2", "B2b", "B3a", "B3b", "B3c", "B4", "B5", "B6", "B7",
              "H1", "H2", "H3", "H4", "H5", "H6", "H7", "H8")
KEEP = ("--- PASS:", "CLI matches:", "sent=1 received=", "qos=[{", "IPS_RESULT ",
        "IPS_BUFFER ", "direct=", "Witness a->b ", "target=", "sessions=", "PASS mode=",
        "HA_SYNC ", "Configuration generation:", "WARNING ", "CRITICAL ", "IPS_ALARM ",
        "No active resource alarms", "inconsistent errors=", "TCP workers=", "RESTORE v",
        "load: cli_pairs_ok=", "recovery: daemon_restart_ms=", "recovery: vpp_restart_ms=", "config_preserved=",
        "commits=", "commit_ns=", "host-edge", "RULE trust|untrust|filler1 ",
        "PASS: all nine arca-fw show commands", "IPSEC_PLAIN ", "snat-full: ",
        "DATAPATH workers=", "arca-firewalld version: ", "expected received=", "expected source=",
        "rolled back ", "closed with nat-address-removed=", "dropped without an address=",
        "PASS: Junos-style CLI", *(f"PASS {step}: " for step in ("1", "2", "3", "3b", "4", "5", "6", "7")),
        "PASS: logical systems", *(f"PASS {step}: " for step in LSYS_STEPS), ": data plane {", "plugin refused: ", "HA_LSYS ",
        "PASS: application identification", *(f"PASS {step}: " for step in APPID_STEPS + APPID_PLUGIN_STEPS + ("A", "B")),
        " expected delivered=", ": answered under policy ", ": no answer", ": standby applications ",
        " binary API applications: ", " binary API delta rows=", "HA_APPID ")
# UDP flows of junos-cli-live.py: step, datagrams sent, datagrams that arrive, their source address at the peer.
JUNOS = (("4 before", 4, 4, "192.0.2.1"), ("4 pending, policy deny", 4, 0, ""), ("4 after the deadline", 4, 4, "192.0.2.1"),
         ("5 udp", 16, 16, "192.0.2.1"), ("5 ipv6 is not translated", 4, 4, "2001:db8:1::2"),
         ("6a the lowest address stays", 4, 4, "192.0.2.1"), ("6b same 5-tuples again", 16, 16, "192.0.2.9"),
         ("6b new flows", 4, 4, "192.0.2.9"), ("6c new flows", 4, 4, "192.0.2.5"),
         ("6c established flows keep their address", 16, 16, "192.0.2.9"),
         ("6d route through host-edge2.7", 4, 4, "198.51.100.1"), ("6d route through host-edge2", 4, 4, "192.0.2.5"),
         ("6d the route moved to host-edge2", 4, 4, "192.0.2.5"), ("6e link down", 4, 0, ""),
         ("6e link up, same flows", 4, 4, "192.0.2.5"), ("6e link up, established flows", 16, 16, "192.0.2.9"),
         ("7b no address and no route", 8, 0, ""), ("7c interface rule without an address", 8, 0, ""),
         ("7c ipv6 still forwarded", 2, 2, "2001:db8:1::2"), ("7d control with source-nat address", 8, 8, "192.0.2.77"),
         ("7e interface rule without an address", 8, 0, ""), ("7f address restored", 8, 8, "192.0.2.1"))


# logical-systems-live.py: the data plane counters after some of the steps. Each system has
# [sessions, maximum, reserved, drops at the maximum, drops full or reserved, drops between systems].
LSYS = (("A1", "{'root': [0, 0, 0, 0, 0, 0], 'LS1': [0, 0, 0, 0, 0, 12], 'LS2': [0, 0, 0, 0, 0, 4]}"),
        ("A4", "{'root': [0, 0, 0, 0, 0, 0], 'LS1': [8, 0, 0, 10, 6, 0], 'LS0': [0, 0, 2, 0, 0, 0]}"),
        ("B2 between systems", "{'root': [2, 0, 0, 0, 0, 5], 'LS1': [4, 4, 0, 2, 0, 2], 'LS2': [6, 0, 0, 0, 0, 2]}"),
        ("B4 pending", "{'root': [2, 0, 0, 0, 0, 5], 'LS1': [6, 8, 0, 2, 0, 2], 'LS2': [0, 0, 0, 0, 0, 2]}"),
        ("B5", "{'root': [2, 0, 0, 0, 1, 5], 'LS1': [6, 8, 0, 2, 2, 2], 'LS2': [6, 0, 6, 0, 1, 2]}"),
        ("B6", "{'root': [2, 0, 0, 0, 1, 5], 'LS1': [12, 14, 0, 2, 2, 2], 'LS2': [10, 0, 0, 0, 1, 2]}"),
        ("B7", "{'root': [2, 0, 0, 0, 1, 5], 'LS1': [12, 14, 0, 2, 2, 2]}"))
# logical-systems-pair.py: LS1 on the nodes a and b of an HA pair after a step, in the same form.
LSYS_PAIR = (("H1", [3, 4, 0, 0, 0, 0], [0, 4, 0, 0, 0, 0]),
             ("H2 snapshot", [3, 4, 0, 0, 0, 0], [3, 4, 0, 0, 0, 0]),
             ("H2 snapshot again", [3, 4, 0, 0, 0, 0], [3, 4, 0, 0, 0, 0]),
             ("H3 delta", [4, 4, 0, 0, 0, 0], [4, 4, 0, 0, 0, 0]),
             ("H3 delta again", [4, 4, 0, 0, 0, 0], [4, 4, 0, 0, 0, 0]),
             ("H3 delta removed", [4, 4, 0, 0, 0, 0], [3, 4, 0, 0, 0, 0]),
             ("H3 binary API", [4, 4, 0, 0, 0, 0], [4, 4, 0, 0, 0, 0]),
             ("H3 binary API removed", [4, 4, 0, 0, 0, 0], [3, 4, 0, 0, 0, 0]),
             ("H3", [4, 4, 0, 0, 0, 0], [4, 4, 0, 0, 0, 0]),
             ("H4", [4, 4, 0, 0, 0, 0], [4, 4, 0, 2, 0, 0]),
             ("H5 one session removed", [4, 4, 0, 0, 0, 0], [3, 4, 0, 2, 0, 0]),
             ("H5", [4, 4, 0, 0, 0, 0], [4, 4, 0, 3, 0, 0]),
             ("H6 snapshot", [4, 4, 0, 0, 0, 0], [4, 4, 0, 3, 0, 0]),
             ("H6", [4, 4, 0, 1, 0, 0], [4, 4, 0, 3, 0, 0]),
             ("H7 maximum 2 on the standby", [4, 4, 0, 1, 0, 0], [4, 2, 0, 3, 0, 0]),
             ("H7 snapshot", [4, 4, 0, 1, 0, 0], [4, 2, 0, 3, 0, 0]),
             ("H7", [4, 4, 0, 1, 0, 0], [4, 2, 0, 4, 0, 0]),
             ("H8 synchronized by the managers", [4, 4, 0, 0, 0, 0], [4, 4, 0, 0, 0, 0]),
             ("H8", [4, 4, 0, 0, 0, 0], [4, 4, 0, 2, 0, 0]))
# Its UDP flows: step, datagrams sent, datagrams that arrive and are answered, the node that holds the lease.
LSYS_PAIR_FLOWS = (("H1 new flows", 3, 3, "a"), ("H3 one more flow", 1, 1, "a"),
                   ("H4 both fenced", 1, 0, "none"), ("H4 established", 4, 4, "b"),
                   ("H4 new flows over the maximum", 2, 0, "b"), ("H5 new flows", 2, 1, "b"),
                   ("H6 both fenced", 1, 0, "none"), ("H6 established", 4, 4, "a"),
                   ("H6 new flow over the maximum", 1, 0, "a"),
                   ("H7 both fenced", 1, 0, "none"), ("H7 established", 4, 4, "b"),
                   ("H7 new flow over the maximum", 1, 0, "b"),
                   ("H8 new flows", 3, 3, "a"), ("H8 one more flow", 1, 1, "a"),
                   ("H8 active manager killed, both fenced", 1, 0, "none"), ("H8 established", 4, 4, "b"),
                   ("H8 new flows over the maximum", 2, 0, "b"))
# Its session deltas through the Binary API of the standby: sessions before and after.
LSYS_PAIR_API = (("add", 3, 4), ("repeat", 4, 4), ("remove", 4, 3), ("add again", 3, 4))
# application-identification-live.py: exchanges between the stacks of the peers that were answered, by the
# policy and the application of their session, and those that were not, by how they ended.
APPID_ANSWERED = {("web", "junos:HTTP"): 11, ("web", "junos:SSL"): 3, ("names", "junos:DNS"): 2, ("names", "junos:NTP"): 2,
                  ("shell", "junos:SSH"): 2, ("all", "junos:HTTP"): 2, ("all", "junos:SSL"): 2, ("all", "junos:DNS"): 2,
                  ("all", "junos:UNKNOWN"): 6}
APPID_REFUSED = {"": 10, " on an open connection": 3, ", the connection did not open": 6}
# The sessions that the Binary API reports: step, number of runs with it, sessions by application.
APPID_API = (("A8", 2, "sessions=5 identifying=1 junos:DNS=1 junos:HTTP=1 junos:UNKNOWN=1 none=1"),
             ("H2", 1, "sessions=4 junos:DNS=1 junos:HTTP=1 junos:UNKNOWN=1 none=1"),
             ("H3", 1, "sessions=6 junos:DNS=1 junos:HTTP=1 junos:SSL=2 junos:UNKNOWN=1 none=1"))
# Session deltas through the Binary API of the standby: rows sent and the sessions it holds afterwards.
APPID_DELTA = (("add", 2, 6), ("repeat", 1, 6), ("remove", 1, 5), ("add again", 1, 6))
# The sessions of the standby after a step, as source port and application.
APPID_SNAPSHOT = "20001=junos:HTTP 20003=- 20004=junos:DNS 20005=junos:UNKNOWN"
APPID_SYNCED = "20001=junos:HTTP 20002=junos:SSL 20003=- 20004=junos:DNS 20005=junos:UNKNOWN"
APPID_STANDBY = (("H2 snapshot", APPID_SNAPSHOT), ("H2 snapshot again", APPID_SNAPSHOT),
                 ("H3 delta", APPID_SNAPSHOT + " 20006=junos:SSL"), ("H3 delta again", APPID_SNAPSHOT + " 20006=junos:SSL"),
                 ("H3 delta removed", APPID_SNAPSHOT), ("H3 binary API", APPID_SYNCED + " 20006=junos:SSL"),
                 ("H3 binary API removed", APPID_SYNCED), ("H3", APPID_SYNCED + " 20006=junos:SSL"),
                 ("H4 established", APPID_SYNCED + " 20006=junos:SSL"),
                 ("H5 synchronized by the managers", "20010=junos:HTTP 20012=junos:DNS"),
                 ("H5 identified and synchronized", "20010=junos:HTTP 20011=junos:SSL 20012=junos:DNS"),
                 ("H5 established", "20010=junos:HTTP 20011=junos:SSL 20012=junos:DNS"))
APPID_PACKETS = r"^([AH]\d .+): sent=(\d+) delivered=(\d+) dropped=(\d+) expected delivered=(\d+) dropped=(\d+)$"
LSYS_FLOW = (r"^(.+): sent=(\d+) received=(\d+) wire=(\d+) replies=(\d+)(?: sources=\['([^']*)'\])? "
             r"expected received=(\d+) replies=(\d+)(?: source=(\S+))?$")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate evidence field")
        result[key] = value
    return result


def read(path):
    return json.loads(path.read_text(), object_pairs_hook=unique)


def one(text, pattern):
    rows = re.findall("^" + pattern + "$", text, re.M)
    require(len(rows) == 1, "missing or duplicate measurement: " + pattern)
    return rows[0]


def times(text, pattern, count):
    require(len(re.findall("^" + pattern + "$", text, re.M)) == count, f"expected {count} measurements: " + pattern)


def release(version):
    require(isinstance(version, str) and re.fullmatch(r"\d+\.\d+\.\d+", version), "not a release version")
    return tuple(map(int, version.split(".")))


def load_gate(path=Path(__file__).with_name("release-gate.json")):
    """Thresholds and the upgrade origin that lab measurements must meet."""
    return check_gate(read(path))


def check_gate(gate):
    release(gate["upgrade_from"])
    limits = [gate["tcp"]["min_mbps"][str(w)] for w in range(3)]
    limits += [gate["tcp"]["max_drain_ms"], gate["tcp"]["min_cps"], gate["tcp"]["max_p99_ms"], gate["ha"]["max_failover_ms"],
               gate["recovery"]["max_daemon_restart_ms"], gate["recovery"]["max_vpp_restart_ms"]]
    require(all(type(x) in (int, float) and math.isfinite(x) and x > 0 for x in limits), "invalid threshold")
    return gate


def expected_skips(profile, path=Path(__file__).with_name("expected-skips.json")):
    declared = read(path)
    require(profile in declared["profiles"], "unknown profile")
    return {row["test"] for row in declared["skips"] if profile in row["profiles"]}


def at_least(label, value, floor):
    value = float(value)
    require(math.isfinite(value) and value >= floor, f"{label}={value:g} is below the required {floor:g}")


def at_most(label, value, ceiling):
    value = float(value)
    require(math.isfinite(value) and 0 < value <= ceiling, f"{label}={value:g} exceeds the allowed {ceiling:g}")


def measure(name, text, gate, osid, version):
    require(isinstance(text, str) and not re.search(r"\b(?:SKIP|FAIL|NOT_RUN|NOT RUN)\b", text),
            "invalid or incomplete live test")
    if name in ("routed", "bridged"):
        one(text, r"--- PASS: TestQoSConfigLive .*")
        one(text, r"--- PASS: TestVPPAPITraffic .*")
        one(text, r"--- PASS: TestVPPSocketLive .*")
        one(text, r".*CLI matches: .*Workers:2 .*Sessions:2 .*NATFailures:0.*")
        for ip in ("192.0.1.2", "2001:db8:1::2"):
            for label in ("permit", "blocked", "unblocked", "fenced", "renewed", "expired", "standalone", "default-deny"):
                rx = int(label in ("permit", "unblocked", "renewed", "standalone"))
                one(text, rf".* {re.escape(ip)} {label} sent=1 received={rx} want={rx} VPP packets=.*")
        if name == "routed":
            for source in ("vpp_traffic_test.go:\\d+:", "CLI matches:"):
                one(text, rf".* {source}.*qos=\[\{{Name:gold Packets:16 Bytes:736 Drops:0\}}\]")
            one(text, r"--- PASS: TestQoSCommandLive .*")
            one(text, r".*Configuration generation: [1-9]\d* \(in-sync\)")
        else:
            one(text, r"--- PASS: TestVPPBridgeSetupLive .*")
    elif name == "writes":
        one(text, "PASS: all nine arca-fw show commands")
        for test in ("TestVPPLeaseLive", "TestVPPBlocksLive", "TestVPPSessionDeltaLive", "TestVPPNATRulesLive"):
            one(text, rf"--- PASS: {test} .*")
        one(text, r".*snat-full: ports=43200-43201 sent=4 received=3 drops=1 NAT failures=1 reused port=4320[01]")
    elif name == "freeze":
        previous, candidate = (re.escape(f"{v}-1.debian{osid}") for v in (gate["upgrade_from"], version))
        for action, transition in (("upgrade", f"{previous}->{candidate}"), ("downgrade", f"{candidate}->{previous}")):
            one(text, rf".*{action}: version={transition} config_preserved=true {SERVICES}")
        one(text, rf"RESTORE v{re.escape(gate['upgrade_from'])} config=identical policy=loaded")
        one(text, r".*load: cli_pairs_ok=[1-9]\d* cli_pairs_failed=0")
        for service in ("daemon", "vpp"):
            at_most(f"{service}_restart_ms", one(text, rf".*recovery: {service}_restart_ms=([1-9]\d*) {SERVICES}"),
                    gate["recovery"][f"max_{service}_restart_ms"])
        for w in range(3):
            mbps, drain, cps, latency, active = one(text, rf"TCP workers={w} bytes=[1-9]\d* Mbps=([\d.]+) drain_ms=([\d.]+) connections=[1-9]\d* cps=([\d.]+) p99_ms=([\d.]+) verified=200 active=(\d+)")
            require(int(active) >= 200, "invalid TCP measurement")
            at_least(f"TCP workers={w} Mbps", mbps, gate["tcp"]["min_mbps"][str(w)])
            at_most(f"TCP workers={w} drain_ms", drain, gate["tcp"]["max_drain_ms"])
            at_least(f"TCP workers={w} cps", cps, gate["tcp"]["min_cps"])
            at_most(f"TCP workers={w} p99_ms", latency, gate["tcp"]["max_p99_ms"])
    elif name == "ips":
        IPS([json.loads(s, object_pairs_hook=unique)
             for s in re.findall(r"^IPS_RESULT (.+)$", text, re.M)])
        require(text.count("IPS_BUFFER held=0 bytes=0 resumed=4 denied=4 expired=0 cleared=0 drops=0") == 2,
                "missing routed/bridged VPP verdict counters")
    elif name == "dhcp":
        one(text, "DHCP VPP direct=6 relay=4 forwarded=4")
        one(text, r"--- PASS: TestDHCPv4EndToEndUDPDirectRelayRenewal .*")
        one(text, r".*direct=192\.0\.2\.100 relay=192\.0\.2\.101 renewals=1 persisted=2")
    elif name == "ipsec":
        for family in ("ipv4", "ipv6"):
            one(text, f"IPSEC_PLAIN control {family} sent=1 leaked=1 injected=1")
            one(text, f"IPSEC_PLAIN guarded {family} sent=1 leaked=0 injected=0 drops=2")
    elif name == "ha":
        one(text, "HA_SYNC active=current standby=current")
        at_most("HA failover elapsed_ms", one(text, r"Witness a->b fenced=1 roundtrips=33 old_delta=0 elapsed_ms=([0-9.]+)"),
                gate["ha"]["max_failover_ms"])
    elif name == "alarms":
        one(text, r"--- PASS: TestResourceAlarmsLive .*")
        for label in ("sessions", "nat-ports"):
            one(text, rf".*WARNING {label} 16/20 \(80%\)")
            one(text, rf".*CRITICAL {label} 19/20 \(95%\)")
        one(text, r".*No active resource alarms")
        for label in ("Session index", "NAT port ownership"):
            one(text, rf".*{label}: inconsistent errors=[1-9]\d*")
        for level, n in (("WARNING", 52), ("CRITICAL", 64), ("clear", 0)):
            one(text, rf".*IPS_ALARM {level} buffers={n}/64 queue={n}/64")
        one(text, "IPS_BUFFER held=0 bytes=0 resumed=0 denied=0 expired=0 cleared=64 drops=0")
    elif name == "junos-cli":
        one(text, r"DATAPATH workers=2 shards=[1-9]\d*")
        one(text, "arca-firewalld version: " + re.escape(version))
        for step in ("1", "2", "3", "3b", "4", "5", "6", "7"):
            one(text, rf"PASS {step}: .*")
        for step, sent, received, source in JUNOS:
            n, sources = f"received={received} replies={received}", re.escape(f"[{source and repr(source)}]")
            one(text, rf"{re.escape(step)}: sent={sent} received={received} wire={received} replies={received} "
                      rf"sources={sources} expected {n} sources={sources}")
        one(text, r"5 tcp: tcp connections=4 established=4 sources=\['192\.0\.2\.1'\] expected source=192\.0\.2\.1")
        require(55 <= int(one(text, r"4: rolled back (\d+) s after commit confirmed 1")) <= 90,
                "commit confirmed 1 did not roll back after one minute")
        before, closed = map(int, one(text, r"6b: sessions from 192\.0\.2\.1 before=(\d+) after=0 "
                                            r"closed with nat-address-removed=(\d+)"))
        require(20 <= before == closed, "the removed address kept sessions")
        one(text, "7c: dropped without an address=8 NAT failures=8 expected 8 and 8")
        one(text, r"PASS: Junos-style CLI \(1-4\) and source-nat interface \(5-7\) against the real daemon, "
                  r"VPP and packets, workers=2")
    elif name == "logical-systems":
        one(text, r"DATAPATH workers=2 shards=[1-9]\d*")
        one(text, "arca-firewalld version: " + re.escape(version))
        for step in LSYS_STEPS:
            one(text, rf"PASS {step}: .*")
        for step, counters in LSYS:
            one(text, re.escape(f"{step}: data plane {counters}") + ".*")
        flows = re.findall(LSYS_FLOW, text, re.M)
        require(len(flows) == len({f[0] for f in flows}) == 68 and
                all(f[2] == f[3] == f[4] == f[6] == f[7] and f[5] == f[8] for f in flows),
                "a flow of logical-systems is missing, repeated or differs from what it expects")

        def total(column, source=None):
            return sum(int(f[column]) for f in flows if source in (None, f[5]))
        require((total(1), total(2), sum(f[2] == "0" for f in flows)) == (168, 111, 19) and
                (total(2, "10.11.2.77"), total(2, "10.11.1.2")) == (8, 6),
                "logical-systems did not send, deliver and translate the packets of its steps")
        one(text, r"plugin refused: ERR line \d+: logical system reserves more than its maximum")
        one(text, r"plugin refused: ERR line \d+: too many logical systems")
        one(text, "PASS: logical systems against the real daemon, plugin and packets, workers=2")
        for step, *nodes in LSYS_PAIR:
            a, b = ({"root": [0] * 6, "LS1": ls1, "LS2": [0] * 6} for ls1 in nodes)
            one(text, re.escape(f"HA_LSYS {step}: a={a} b={b}"))
        for step, sent, received, node in LSYS_PAIR_FLOWS:
            one(text, re.escape(f"HA_LSYS {step}: sent={sent} received={received} replies={received} "
                                f"expected={received} through={node}"))
        for step, before, after in LSYS_PAIR_API:
            one(text, re.escape(f"HA_LSYS H3 binary API {step}: rows=1 sessions={before}->{after}"))
        at_most("logical systems HA failover elapsed_ms", one(text, r"HA_LSYS H8 election a->b fenced=1 elapsed_ms=([0-9.]+)"),
                gate["ha"]["max_failover_ms"])
        require(len(re.findall(r"^HA_LSYS ", text, re.M)) == len(LSYS_PAIR) + len(LSYS_PAIR_FLOWS) + len(LSYS_PAIR_API) + 1,
                "logical-systems has a line of the HA pair that the release gate does not check")
        one(text, "PASS: logical systems on an HA pair against two plugin processes, the HA managers and packets")
    elif name == "application-identification":
        times(text, r"DATAPATH workers=2 shards=[1-9]\d*", 2)
        one(text, "arca-firewalld version: " + re.escape(version))
        for step in APPID_PLUGIN_STEPS:
            times(text, rf"PASS {step}: .*", 2)
        for step in APPID_STEPS:
            one(text, rf"PASS {step}: .*")
        packets = re.findall(APPID_PACKETS, text, re.M)
        labels = Counter(p[0] for p in packets)
        require(all(p[2:4] == p[4:6] and int(p[1]) == int(p[2]) + int(p[3]) for p in packets) and
                sorted(Counter(label[0] + str(n) for label, n in labels.items()).items()) == [("A2", 79), ("H1", 12)],
                "a step of application-identification is missing, repeated or differs from what it expects")

        def total(part):
            return tuple(sum(int(p[i]) for p in packets if p[0][0] == part) for i in (1, 2, 3))
        require((total("A"), total("H")) == ((580, 492, 88), (56, 52, 4)),
                "application-identification did not send, deliver and drop the packets of its steps")
        for mode in ("routed", "bridged"):
            one(text, f"PASS A: {mode} sent=290 delivered=246 dropped=44 workers=2")
        for step, count, sessions in APPID_API:
            times(text, f"{step} binary API applications: {sessions}", count)
        require(Counter(re.findall(r": answered under policy (\S+) as (\S+)$", text, re.M)) == APPID_ANSWERED and
                Counter(re.findall(r": no answer(.*)$", text, re.M)) == APPID_REFUSED,
                "application-identification did not answer and refuse the exchanges of its steps")
        one(text, "PASS B: exchanges=53 answered=32 refused=20 left-unidentified=1 "
                  "through the daemon, the plugin and the stacks of the peers")
        one(text, r"PASS B6: .* the log has a start line with policy and application for 32 sessions and none for 6 flows "
                  r"that were refused")
        require(55 <= int(one(text, r"B5: rolled back (\d+) s after commit confirmed 1")) <= 90,
                "commit confirmed 1 did not roll back after one minute")
        one(text, "PASS: application identification against the plugin, the daemon, its CLI and packets, workers=2")
        one(text, "PASS: application identification against the plugin and packets across a bridge domain, workers=2")
        for step, applications in APPID_STANDBY:
            one(text, re.escape(f"{step}: standby applications {applications}"))
        times(text, r".*: standby applications .*", len(APPID_STANDBY))
        for step, rows, sessions in APPID_DELTA:
            one(text, f"H3 {step} binary API delta rows={rows} sessions={sessions}")
        at_most("application identification HA failover elapsed_ms",
                one(text, r"HA_APPID H5 election a->b fenced=1 elapsed_ms=([0-9.]+)"), gate["ha"]["max_failover_ms"])
        times(text, "HA_APPID .*", 1)
        one(text, "PASS: application identification on an HA pair against two plugin processes, the HA managers and "
                  "packets: sent=56 delivered=52 dropped=4")
    else:
        rate = int(name.split("-")[1])
        count = rate * 5
        for target, n in ((8192, 8192), (rate, count)):
            elapsed, pps = map(float, one(text, rf"target={target} tx={n} rx={n} missing=0 elapsed=([0-9.]+) pps=([0-9.]+) oerrors=0 ierrors=0"))
            require(elapsed > 0 and abs(pps * elapsed - n) < n * .001 and pps >= target * .95,
                    "offered load mismatch")
        one(text, rf"sessions=8192 packets={count + 8192}")
        one(text, rf"PASS mode=v2 pps={rate}")
        start, end = map(int, one(text, r"commits=20 start=(\d+) end=(\d+)"))
        require(8192 < start < end < count + 8192 and
                len(re.findall(r"^commit_ns=[1-9]\d*$", text, re.M)) == 20, "missing commit overlap")
        one(text, r"--- PASS: TestCommitTrafficSavedLive .*")
        for i, direction in enumerate(("rx", "tx"), 1):
            one(text, rf"host-edge{i} .*{direction} packets +{count+8192}")
        one(text, r"RULE trust\|untrust\|filler1 8192")


def summarize(name, raw, sha, version, osid, digest, gate):
    """Derive one evidence entry from a raw lab log; the release gate repeats this."""
    text = raw.decode()
    one(text, rf"LAB {sha} {re.escape(version)} debian{osid} {digest}")
    host = json.loads(one(text, r"LAB HOST (\{.*\})"), object_pairs_hook=unique)
    require(isinstance(host, dict) and set(host) == {"hostname", "os", "kernel", "vpp"} and
            all(isinstance(v, str) and v for v in host.values()), "invalid lab host record")
    require(host["os"].startswith(f"Debian GNU/Linux {osid} ") and host["vpp"].startswith("26.10"),
            "lab host does not match the package target")
    started = one(text, rf"LAB START {re.escape(name)} ({STAMP})")
    finished = one(text, rf"LAB END {re.escape(name)} ({STAMP})")
    require(datetime.strptime(started, "%Y-%m-%dT%H:%M:%SZ") <= datetime.strptime(finished, "%Y-%m-%dT%H:%M:%SZ"),
            "lab test ended before it started")
    one(text, "LAB PASS " + re.escape(name))
    measure(name, text, gate, osid, version)
    selected = "\n".join(line for line in text.splitlines() if any(k in line for k in KEEP))
    measure(name, selected, gate, osid, version)
    return dict(status="PASS", host=host, started=started, finished=finished,
                log_sha256=hashlib.sha256(raw).hexdigest(), measurements=selected)


def members():
    return [f"{osid}/{name}.log" for osid in SUITES for name in LAB]


def load_logs(path):
    logs = {}
    with tarfile.open(path, "r:gz") as bundle:
        for member in bundle:
            require(member.isfile() and member.name not in logs and member.size <= 64 << 20,
                    "invalid lab log bundle member")
            logs[member.name] = bundle.extractfile(member).read()
    require(set(logs) == set(members()), "lab log bundle does not hold exactly the required logs")
    return logs


def check_lab(entry, name, sha, version, osid, digest, gate, logs):
    require(entry["commit"] == sha and entry["version"] == version and
            entry["upgrade_from"] == gate["upgrade_from"] and
            entry["debian"] == osid and entry["deb_sha256"] == digest, "lab identity mismatch")
    require(set(entry["tests"]) == set(LAB), "incomplete lab inventory")
    test = entry["tests"][name]
    require(test["status"] == "PASS", "lab status is not PASS")
    raw = logs[f"{osid}/{name}.log"]
    require(test["log_sha256"] == hashlib.sha256(raw).hexdigest(), "raw log hash mismatch")
    require(test == summarize(name, raw, sha, version, osid, digest, gate), "evidence differs from its raw log")


def package(root, osid, version, sha):
    folder = root / ("candidate-" + SUITES[osid])
    require((folder / "installed.sha").read_text().strip() == sha, "wrong install receipt")
    filename = f"arca-firewall_{version}-1.debian{osid}_amd64.deb"
    digest = hashlib.sha256((folder / filename).read_bytes()).hexdigest()
    require((folder / "SHA256SUMS").read_text().strip() == f"{digest}  dist/{filename}",
            "package checksum mismatch")
    return digest


def result(name, status, reason="", command="profile evidence"):
    return dict(name=name, mandatory=True, status=status, reason=reason,
                command=command, duration_seconds=0)


def go_tests(summary, profile):
    """Per-test Go results: nothing failed and every skipped test is declared for the profile."""
    require(isinstance(summary, dict) and type(summary.get("pass")) is int and summary["pass"] > 0 and
            summary.get("fail") == 0 and summary.get("failed") == [] and
            isinstance(summary.get("skipped"), list) and summary.get("skip") == len(summary["skipped"]) and
            all(isinstance(name, str) for name in summary["skipped"]), "invalid Go test summary")
    unexpected = sorted(set(summary["skipped"]) - expected_skips(profile))
    require(not unexpected, "unexpected SKIP: " + ", ".join(unexpected))


def evaluate(profile, records, root, version, sha, dirty, gate=None):
    require(profile in ("development", "ci", "release"), "unknown profile")
    extra = []

    def check(name, fn):
        try:
            value = fn()
        except (FileNotFoundError, KeyError) as exc:
            extra.append(result(name, "NOT RUN", str(exc)))
        except (OSError, ValueError, TypeError, AttributeError, IndexError, EOFError,
                tarfile.TarError, zlib.error) as exc:
            extra.append(result(name, "FAIL", str(exc)))
        else:
            extra.append(result(name, "PASS"))
            return value

    if profile != "development":
        def development():
            report = read(root / "development-report/validation-report.json")
            env = report["environment"]
            require(not dirty and re.fullmatch("[0-9a-f]{40}", sha) and
                    report["product"] == "arca-firewall" and report["profile"] == "development" and
                    report["version"] == version and report["checks_passed"] is True and
                    env["git_commit"] == sha and env["git_dirty"] is False, "wrong development report")
            checks = report["checks"]
            require(isinstance(checks, list) and all(isinstance(r, dict) and
                    isinstance(r.get("name"), str) and type(r.get("mandatory")) is bool and
                    r.get("status") in ("PASS", "SKIP", "FAIL", "NOT RUN") and
                    type(r.get("duration_seconds")) is int and isinstance(r.get("reason"), str) and
                    isinstance(r.get("command"), str) for r in checks), "invalid check format")
            for name in ("go-test", "terraform-provider-tests"):
                go_tests(report["go_tests"][name], "development")
            return checks

        records = check("development-provenance", development) or []

        def race():
            require((root / "development-report/race.sha").read_text().strip() == sha, "missing matching race run")
            go_tests(read(root / "development-report/go-race.json"), "ci")

        check("go-race", race)
        packages = {}
        for osid in SUITES:
            digest = check("plugin-deb-install-api-debian" + osid, lambda: package(root, osid, version, sha))
            if digest:
                packages[osid] = digest
                extra[-1]["command"] = "CI build, install and socket smoke; SHA256 " + digest
        if profile == "release":
            def lab_data():
                limits = check_gate(gate) if gate else load_gate()
                require(release(limits["upgrade_from"]) < release(version),
                        "upgrade_from must be an earlier release than the candidate")
                lab = read(root / "lab-evidence.json")
                require(set(lab) == set(SUITES), "expected Debian 12 and 13")
                return limits, lab, load_logs(root / "lab-logs.tar.gz")

            limits, lab, logs = check("lab-inventory", lab_data) or ({}, {}, {})
            if limits:
                extra[-1]["command"] = "release-gate.json revision %s, upgrade from %s" % (
                    limits.get("revision"), limits["upgrade_from"])
            for osid in SUITES:
                for name in LAB:
                    check(f"{name}-debian{osid}", lambda: check_lab(
                        lab[osid], name, sha, version, osid, packages[osid], limits, logs))

    # Reconstruct the required inventory independently of supplied mandatory flags.
    rows = []
    for name in DEVELOPMENT:
        matches = [r for r in records if r["name"] == name]
        if not matches:
            rows.append(result(name, "NOT RUN", "required result missing"))
        elif len(matches) != 1 or matches[0]["mandatory"] is not True:
            rows.append(result(name, "FAIL", "duplicate or downgraded mandatory check"))
        else:
            rows.append(matches[0])
    for r in records:
        if r["name"] not in DEVELOPMENT:
            if r["mandatory"]:
                rows.append(result(r["name"], "FAIL", "unexpected mandatory check"))
            elif profile == "development":
                rows.append(r)
    return rows + extra


def collect(root, logs, sha, version, gate):
    """Write lab-evidence.json and lab-logs.tar.gz from the raw logs of both hosts."""
    evidence = {}
    with tarfile.open(root / "lab-logs.tar.gz", "w:gz") as bundle:
        for osid in SUITES:
            digest = package(root, osid, version, sha)
            tests = {}
            for name in LAB:
                path = logs / osid / (name + ".log")
                raw = path.read_bytes()
                tests[name] = summarize(name, raw, sha, version, osid, digest, gate)
                info = tarfile.TarInfo(f"{osid}/{name}.log")
                info.size, info.mode, info.mtime = len(raw), 0o644, int(path.stat().st_mtime)
                bundle.addfile(info, io.BytesIO(raw))
            evidence[osid] = dict(commit=sha, version=version, upgrade_from=gate["upgrade_from"],
                                  debian=osid, deb_sha256=digest, tests=tests)
    (root / "lab-evidence.json").write_text(json.dumps(evidence, indent=2) + "\n")


if __name__ == "__main__":
    import subprocess
    root, logs = map(Path, sys.argv[1:])
    candidate = Path(__file__).parent.with_name("VERSION").read_text().strip()
    limits = load_gate()
    require(release(limits["upgrade_from"]) < release(candidate),
            "upgrade_from must be an earlier release than the candidate")
    collect(root, logs, subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip(), candidate, limits)
