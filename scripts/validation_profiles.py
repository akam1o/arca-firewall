"""Fail-closed profile aggregation. CI receipts come from this workflow's jobs."""
import hashlib
import json
import math
from pathlib import Path
import re
import runpy
import sys

DEVELOPMENT = """go-test go-vet gofmt-check git-diff-check shell-syntax
cross-build-linux-amd64 terraform-provider-tests ansible-py-compile
license-review sbom-generate cli-consistency""".split()
SUITES = {"12": "bookworm", "13": "trixie"}
LAB = ("routed", "bridged", "ips", "dhcp", "ha", "alarms", "freeze", "trex-128000")
IPS = runpy.run_path(str(Path(__file__).with_name("check-ips-delivery.py")))["check"]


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


def measure(name, text):
    require(isinstance(text, str) and not re.search(r"\b(?:SKIP|FAIL|NOT_RUN|NOT RUN)\b", text),
            "invalid or incomplete live test")
    if name in ("routed", "bridged"):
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
    elif name == "freeze":
        one(text, r"RESTORE v0\.48\.0 config=identical policy=loaded")
        one(text, r".*load: cli_pairs_ok=[1-9]\d* cli_pairs_failed=0")
        for service in ("daemon", "vpp"):
            one(text, rf".*recovery: {service}_restart_ms=[1-9]\d* services=vpp=active arca-firewall-vpp-ifaces=active arca-firewalld=active *")
        for w in range(3):
            mbps, cps, latency, active = one(text, rf"TCP workers={w} bytes=[1-9]\d* Mbps=([\d.]+) connections=[1-9]\d* cps=([\d.]+) p99_ms=([\d.]+) verified=200 active=(\d+)")
            require(int(active) >= 200 and all(math.isfinite(float(x)) and float(x) > 0 for x in (mbps, cps, latency)), "invalid TCP measurement")
    elif name == "ips":
        IPS([json.loads(s, object_pairs_hook=unique)
             for s in re.findall(r"^IPS_RESULT (.+)$", text, re.M)])
        require(text.count("IPS_BUFFER held=0 bytes=0 resumed=4 denied=4 expired=0 cleared=0 drops=0") == 2,
                "missing routed/bridged VPP verdict counters")
    elif name == "dhcp":
        one(text, "DHCP VPP direct=6 relay=4 forwarded=4")
        one(text, r"--- PASS: TestDHCPv4EndToEndUDPDirectRelayRenewal .*")
        one(text, r".*direct=192\.0\.2\.100 relay=192\.0\.2\.101 renewals=1 persisted=2")
    elif name == "ha":
        one(text, "HA_SYNC active=current standby=current")
        ms = float(one(text, r"Witness a->b fenced=1 roundtrips=33 old_delta=0 elapsed_ms=([0-9.]+)"))
        require(math.isfinite(ms) and ms > 0, "invalid failover time")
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


def check_lab(entry, name, sha, version, osid, digest):
    require(entry["commit"] == sha and entry["version"] == version and
            entry["debian"] == osid and entry["deb_sha256"] == digest, "lab identity mismatch")
    require(set(entry["tests"]) == set(LAB), "incomplete lab inventory")
    test = entry["tests"][name]
    require(test["status"] == "PASS", "lab status is not PASS")
    measure(name, test["measurements"])
    if name == "freeze":
        pkg = re.escape(version + "-1.debian" + osid)
        for action, transition in (("upgrade", r"0\.48\.0->" + pkg), ("downgrade", pkg + r"->0\.48\.0")):
            one(test["measurements"], rf".*{action}: version={transition} config_preserved=true services=vpp=active arca-firewall-vpp-ifaces=active arca-firewalld=active *")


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


def evaluate(profile, records, root, version, sha, dirty):
    require(profile in ("development", "ci", "release"), "unknown profile")
    extra = []

    def check(name, fn):
        try:
            value = fn()
        except (FileNotFoundError, KeyError) as exc:
            extra.append(result(name, "NOT RUN", str(exc)))
        except (OSError, ValueError, TypeError, AttributeError, IndexError) as exc:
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
            return checks

        records = check("development-provenance", development) or []
        check("go-race", lambda: require((root / "development-report/race.sha").read_text().strip() == sha,
                                         "missing matching race run"))
        packages = {}
        for osid in SUITES:
            digest = check("plugin-deb-install-api-debian" + osid, lambda: package(root, osid, version, sha))
            if digest:
                packages[osid] = digest
                extra[-1]["command"] = "CI build, install and socket smoke; SHA256 " + digest
        if profile == "release":
            def lab_data():
                lab = read(root / "lab-evidence.json")
                require(set(lab) == set(SUITES), "expected Debian 12 and 13")
                return lab

            lab = check("lab-inventory", lab_data) or {}
            for osid in SUITES:
                for name in LAB:
                    check(f"{name}-debian{osid}", lambda: check_lab(
                        lab[osid], name, sha, version, osid, packages[osid]))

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


def collect(directory, sha, version, osid, digest):
    """Retain only the measurement lines needed by the release verifier."""
    tests = {}
    for name in LAB:
        text = (directory / (name + ".log")).read_text()
        one(text, rf"LAB {sha} {version} debian{osid} {digest}")
        one(text, "LAB PASS " + name)
        measure(name, text)
        keep = ("--- PASS:", "CLI matches:", "sent=1 received=", "qos=[{", "IPS_RESULT ",
                "IPS_BUFFER ", "direct=", "Witness a->b ", "target=", "sessions=", "PASS mode=",
                "HA_SYNC ", "Configuration generation:", "WARNING ", "CRITICAL ", "IPS_ALARM ",
                "No active resource alarms", "inconsistent errors=", "TCP workers=", "RESTORE v0.",
                "load: cli_pairs_ok=", "recovery: daemon_restart_ms=", "recovery: vpp_restart_ms=", "config_preserved=",
                "commits=", "commit_ns=", "host-edge", "RULE trust|untrust|filler1 ")
        selected = "\n".join(line for line in text.splitlines() if any(k in line for k in keep))
        measure(name, selected)
        tests[name] = {"status": "PASS", "measurements": selected}
    return dict(commit=sha, version=version, debian=osid, deb_sha256=digest, tests=tests)


if __name__ == "__main__":
    import subprocess
    root, logs = map(Path, sys.argv[1:])
    sha = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    version = one(Path("Makefile").read_text(), r"VERSION \?= ([0-9.]+)")
    evidence = {osid: collect(logs / osid, sha, version, osid, package(root, osid, version, sha))
                for osid in SUITES}
    (root / "lab-evidence.json").write_text(json.dumps(evidence, indent=2) + "\n")
