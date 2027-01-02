"""Synthetic profile fixtures never leave the temporary directory."""
import hashlib
import itertools
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from validation_profiles import DEVELOPMENT, LAB, SUITES, evaluate, result


def fixture(name, osid="12"):
    if name == "freeze":
        services = "services=vpp=active arca-firewall-vpp-ifaces=active arca-firewalld=active"
        return "\n".join([
            f"upgrade: version=0.48.0->1.2.3-1.debian{osid} config_preserved=true {services}",
            "RESTORE v0.48.0 config=identical policy=loaded",
            "load: cli_pairs_ok=100 cli_pairs_failed=0",
            f"recovery: daemon_restart_ms=500 {services}",
            f"recovery: vpp_restart_ms=1000 {services}",
            *(f"TCP workers={w} bytes=100 Mbps=1 connections=20 cps=4 p99_ms=10 verified=200 active=201" for w in range(3)),
            f"downgrade: version=1.2.3-1.debian{osid}->0.48.0 config_preserved=true {services}",
        ])
    if name in ("routed", "bridged"):
        lines = ["--- PASS: TestVPPAPITraffic (1s)", "--- PASS: TestVPPSocketLive (1s)",
                 "CLI matches: {Workers:2 Shards:64 Sessions:2 SessionLimit:100000 NATFailures:0}"]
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
    if name == "dhcp":
        return "--- PASS: TestDHCPv4EndToEndUDPDirectRelayRenewal (1s)\ndirect=192.0.2.100 relay=192.0.2.101 renewals=1 persisted=2\nDHCP VPP direct=6 relay=4 forwarded=4"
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
        self.dev = dict(product="arca-firewall", profile="development", checks_passed=True,
                        version="1.2.3", environment=dict(git_commit=self.sha, git_dirty=False),
                        checks=[result(k, "PASS") for k in DEVELOPMENT])
        folder = self.root / "development-report"
        folder.mkdir()
        (folder / "race.sha").write_text(self.sha)
        self.lab = {}
        for osid, suite in SUITES.items():
            d = self.root / ("candidate-" + suite)
            d.mkdir()
            filename = f"arca-firewall_1.2.3-1.debian{osid}_amd64.deb"
            (d / filename).write_text(osid)
            digest = hashlib.sha256(osid.encode()).hexdigest()
            (d / "SHA256SUMS").write_text(f"{digest}  dist/{filename}")
            (d / "installed.sha").write_text(self.sha)
            self.lab[osid] = dict(commit=self.sha, version="1.2.3", debian=osid, deb_sha256=digest,
                                   tests={k: dict(status="PASS", measurements=fixture(k, osid)) for k in LAB})

    def test_freeze(self):
        for field in ("verified=200", "active=201", "workers=2", "debian12", "config=identical", "cli_pairs_failed=0"):
            self.lab["12"]["tests"]["freeze"]["measurements"] = fixture("freeze").replace(field, "missing")
            self.assertFalse(self.passed())

    def passed(self, profile="release", dirty=False):
        (self.root / "development-report/validation-report.json").write_text(json.dumps(self.dev))
        (self.root / "lab-evidence.json").write_text(json.dumps(self.lab))
        rows = evaluate(profile, [], self.root, "1.2.3", self.sha, dirty)
        return all(r["status"] == "PASS" for r in rows)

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
                row["measurements"] = ""
                self.assertFalse(self.passed())
                row["measurements"] = fixture(name, osid)
        self.lab["12"]["tests"]["trex-128000"]["measurements"] = fixture("trex-128000").replace("rx=640000", "rx=639999")
        self.assertFalse(self.passed())
        self.assertTrue(self.passed("ci"))

    def test_identity(self):
        for key in ("commit", "version", "deb_sha256", "debian"):
            old = self.lab["13"][key]
            self.lab["13"][key] = "wrong"
            self.assertFalse(self.passed())
            self.lab["13"][key] = old
        self.dev["checks"].pop()
        self.assertFalse(self.passed())
        self.assertFalse(self.passed("ci"))

    def test_ci(self):
        self.assertTrue(self.passed("ci"))
        for path in ("development-report/race.sha", "candidate-trixie/installed.sha", "candidate-bookworm/SHA256SUMS"):
            file = self.root / path
            data = file.read_bytes()
            file.unlink()
            self.assertFalse(self.passed("ci"))
            self.assertFalse(self.passed())
            file.write_bytes(data)

    def test_signing_guard(self):
        self.assertTrue(self.passed())
        for path in self.root.glob("candidate-*/*.deb"):
            (self.root / path.name).write_bytes(path.read_bytes())
        rows = evaluate("release", [], self.root, "1.2.3", self.sha, False)
        report = dict(self.dev, profile="release", checks=rows, release_ready=True)
        script = Path(__file__).with_name("check-release-assets.py")

        def allowed():
            (self.root / "validation-report.json").write_text(json.dumps(report))
            return subprocess.run([sys.executable, script, self.root, "1.2.3", self.sha],
                                  capture_output=True).returncode == 0

        self.assertTrue(allowed())
        for status in ("SKIP", "NOT RUN", "FAIL"):
            rows[-1]["status"] = status
            self.assertFalse(allowed())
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
