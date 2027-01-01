"""Measure routed UDP delivery while the isolated VPP applies policy updates."""
import concurrent.futures
import ctypes
import os
from pathlib import Path
import select
import socket
import statistics
import struct
import subprocess
import sys
import time

root = Path(sys.argv[1])
trace = os.environ.get("VPP_TEST_RELOAD_TRACE") == "1"
rule_calls = []


def report_trace(start, end):
    updates, rules = [], []
    for line in (root / "log").read_text(errors="replace").splitlines():
        if line.startswith(("AF_UPDATE ", "AF_RULES ")):
            kind, *fields = line.split()
            row = list(map(int, fields))
            if start <= row[1] <= end:
                (updates if kind == "AF_UPDATE" else rules).append(row)
    if len(updates) != 20 or len(rules) != 20 or len(rule_calls) != 20:
        raise RuntimeError(("incomplete reload trace", len(updates), len(rules), len(rule_calls)))
    workers = int(os.environ["VPP_TEST_WORKERS"])
    for update, rule, call in zip(updates, rules, rule_calls):
        if (len(update) != 6 or len(rule) != 3 or update[0] != int(workers > 0)
                or update[1:] != sorted(update[1:])
                or not update[-1] <= call[0] <= rule[1] <= rule[2] <= call[1]):
            raise RuntimeError(("unexpected trace order or barrier", update, rule, call))
    def summary(label, values):
        print(f"{label}_us={statistics.median(values)/1000:.1f} max_us={max(values)/1000:.1f}")
    for i, label in enumerate(("prepare", "wait", "apply", "release"), 1):
        summary(label, [r[i+1]-r[i] for r in updates])
    summary("rules", [r[2]-r[1] for r in rules])
    summary("rules_cli", [b-a for a, b in rule_calls])
    print(f"trace_updates=20 sync={updates[0][0]} rules_barriers={sum(r[0] for r in rules)}")
    # Overlap is not causality; report disjoint counts and keep the raw spans.
    slow = [tuple(map(int, line.split())) for line in (root / "slow.tsv").read_text().splitlines()]
    overlap = [0]*4
    for a, b in slow:
        update = any(a < r[5] and b > r[2] for r in updates)
        rule = any(a < r[2] and b > r[1] for r in rules)
        overlap[update + 2*rule] += 1
    print(f"slow_5ms={len(slow)} neither={overlap[0]} update_only={overlap[1]} "
          f"rules_only={overlap[2]} both={overlap[3]}")
    for u, r, c in zip(updates, rules, rule_calls):
        print("trace_ns", *u, *r, *c)


def ctl(*args):
    return vpp("arca-fw", *args)


def vpp(*args):
    return subprocess.check_output(
        ["vppctl", "-s", root / "cli.sock", *args],
        timeout=5, text=True).strip()


def apply(action, path):
    result = ctl(action, path)
    if result != "OK":
        raise RuntimeError(result)


def endpoint(i):
    with open(f"/run/netns/peer{i}", "rb") as ns:
        if ctypes.CDLL(None, use_errno=True).setns(ns.fileno(), 0):
            raise OSError(ctypes.get_errno(), "setns")
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((f"192.0.{i}.2", 43000 - i * 1000))
    return sock


def counters():
    lines = ctl("show", "rules").splitlines()
    values = {s.split()[1]: int(s.split()[2]) for s in lines
              if s.startswith(("RULE ", "NAT "))}
    return values["trust|untrust|probe"], values["translate"]


def counts(total, trust):
    if active:
        trust += len(resident)
    rows = [line.split() for line in ctl("show", "rules").splitlines()]
    actual = (int(next(r for r in rows if r[0] == "STATS")[4]),
              int(next(r for r in rows if r[:2] == ["ZONE", "trust"])[-1]))
    if actual != (total, trust):
        raise RuntimeError(("session counts", actual, total, trust))


base = (root / "fw.conf").read_text().split("QOS_LINE")[0]
prefix, rule = base.split("RULE ", 1)
nat = os.environ.get("VPP_TEST_RELOAD_NAT") == "1"
target = "RULE " + rule + f"SNAT translate trust untrust udp {41000 if nat else 41001} any any 192.0.2.1 45000 45000\n"
other = "".join(f"RULE trust untrust filler{i} permit udp {10000+i} any any\n"
                for i in range(511))
other += "SNAT other trust untrust udp 11000 any any 192.0.2.1 45001 45001\n"
paths = [root / "first", root / "last"]
paths[0].write_text(prefix + target + other)
paths[1].write_text(prefix + other + target)
commit = os.environ.get("VPP_TEST_COMMIT") == "1"
active = os.environ.get("VPP_TEST_RELOAD_ACTIVE") == "1"
if trace and not (active and commit):
    raise RuntimeError("trace requires active commit traffic and a trace build")
if active and (not commit or os.environ.get("VPP_TEST_RELOAD_RESIDENT") == "1"):
    raise RuntimeError("active workload requires commit mode without imported sessions")
if commit:
    daemon = subprocess.Popen([os.environ["VPP_TEST_DAEMON"], "-test.timeout=60s",
                               "-test.run=^TestCommitTrafficLive$"],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    def response(prefix):
        for line in daemon.stdout:
            if line.startswith(prefix):
                return line.strip()
            print(line, end="")
        raise RuntimeError("missing " + prefix)

    response("COMMIT_READY")
else:
    apply("load", paths[0])
resident = {}
if os.environ.get("VPP_TEST_RELOAD_RESIDENT") == "1":
    if not commit:
        raise RuntimeError("resident workload requires VPP_TEST_COMMIT=1")
    batch = root / "resident"
    with batch.open("w") as f:
        for i in range(8192):
            rule_id = 1 + i % 509
            pair = f"192.0.1.2 {20000+i} 192.0.2.2 {10000+rule_id}"
            key = f"trust|untrust|filler{rule_id}"
            resident[20000+i] = key
            f.write(f"SYNC udp {pair} {pair} {key} 300 0\n")
    if ctl("import", "sessions", batch) != "OK":
        raise RuntimeError("resident import failed")
    counts(len(resident), 0)
if os.environ.get("VPP_TEST_RELOAD_IMPORT") == "1":
    def check_features(name, expected):
        output = vpp("show", "interface", "features", name)
        nodes = {line.strip().split()[0] for line in output.splitlines()
                 if line.strip().startswith("arca-fw-")}
        if nodes != expected:
            raise RuntimeError((name, nodes, expected, output))

    features = {"arca-fw-" + n for n in ("prerouting", "postrouting", "prerouting-v6",
                                         "postrouting-v6", "l2-ip4", "l2-ip6")}
    check_features("host-edge1", features)
    vpp("set", "interface", "feature", "host-edge1", "arca-fw-prerouting",
        "arc", "ip4-unicast", "disable")
    check_features("host-edge1", features - {"arca-fw-prerouting"})
    apply("update", paths[0])
    check_features("host-edge1", features)
    for _ in range(2):
        loop = vpp("create", "loopback", "interface")
        if not loop.startswith("loop"):
            raise RuntimeError(loop)
        apply("update", paths[0])
        check_features(loop, features)
        result = vpp("delete", "loopback", "interface", "intfc", loop)
        if any(line.split()[:1] == [loop] for line in vpp("show", "interface").splitlines()):
            raise RuntimeError(("loopback removal failed", result))
    print("feature repair and repeated interface creation verified")
    # Force multiple bitmap words per shard; leave holes between survivors.
    batch = root / "sessions"
    with batch.open("w") as f:
        for i in range(8192):
            pair = f"192.0.1.2 {20000+i} 192.0.2.2 {10000+i%2}"
            f.write(f"SYNC udp {pair} {pair} filler{i%2} 60 0\n")
    if ctl("import", "sessions", batch) != "OK":
        raise RuntimeError("import failed")
    counts(8192, 0)
    changed = root / "changed"
    changed.write_text(paths[0].read_text().replace("filler0 permit", "filler0 deny"))
    apply("update", changed)
    counts(4096, 0)
    survivors = ctl("show", "sessions").splitlines()
    if {int(s.split()[3]) for s in survivors if s.startswith("SESSION ")} != set(range(20001, 28192, 2)):
        raise RuntimeError("wrong survivors")
    apply("update", changed)
    counts(4096, 0)
    pair = "192.0.1.2 20001 192.0.2.2 10001"
    batch.write_text(f"SYNC udp {pair} {pair} absent 60 0\n")
    if ctl("sync", "sessions", batch) != "OK":
        raise RuntimeError("HA overwrite failed")
    counts(4096, 0)
    apply("update", changed)
    counts(4095, 0)
    if any(s.startswith("SESSION udp 192.0.1.2 20001 ") for s in ctl("show", "sessions").splitlines()):
        raise RuntimeError("unknown HA rule survived")
    print("overwritten HA session with unknown rule pruned")
    # filler19 and filler86 share FNV-1a bucket 201 in the reverse index.
    with batch.open("w") as f:
        for i in (19, 86):
            pair = f"192.0.1.2 {20000+i} 192.0.2.2 {10000+i}"
            f.write(f"SYNC udp {pair} {pair} filler{i} 60 0\n")
    if ctl("import", "sessions", batch) != "OK":
        raise RuntimeError("collision import failed")
    counts(2, 0)
    changed.write_text(paths[0].read_text().replace("filler19 permit", "filler19 deny"))
    apply("update", changed)
    counts(1, 0)
    if " filler86 " not in ctl("show", "sessions"):
        raise RuntimeError("wrong collision survivor")
    print("colliding rule keys retained only filler86")
    batch.write_text("")
    if ctl("import", "sessions", batch) != "OK":
        raise RuntimeError("reset failed")
    apply("load", paths[0])
    counts(0, 0)
    print("imported=8192 retained=4096 reset=0")
rx = endpoint(2)
control_rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
control_rx.bind(("192.0.2.2", 10000))
control_rx.settimeout(2)
if commit:
    changed_rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    changed_rx.bind(("192.0.2.2", 10511))
tx = endpoint(1)
if commit:
    changed_tx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    changed_tx.bind(("192.0.1.2", 42003))
dest = rx.getsockname()
peer = ("192.0.2.1", 45000) if nat else tx.getsockname()
expected = (1, int(nat))
packet_trace = os.environ.get("VPP_TEST_PACKET_TRACE") == "1"
if packet_trace:
    vpp("trace", "add", "af-packet-input", "1")
tx.sendto(b"warm", dest)
rx.settimeout(2)
if rx.recvfrom(64) != (b"warm", peer) or counters() != expected:
    raise RuntimeError("warmup or initial counters failed")
if packet_trace:
    output = vpp("show", "trace")
    header = "tpacket3_hdr" if os.environ.get("VPP_TEST_AF_PACKET") == "default" else "tpacket2_hdr"
    if header not in output:
        raise RuntimeError(("unexpected AF_PACKET trace", header, output[:1200]))
    print("warmup trace verified", header)
    vpp("clear", "trace")
if active:
    resident = {20000+i: f"trust|untrust|filler{1+i%509}" for i in range(8192)}
    native = os.environ.get("VPP_TEST_GENERATOR")
    if native and trace:
        raise RuntimeError("reload trace requires the Python generator")
    command = [native] if native else [sys.executable, Path(__file__).with_name("vpp-active.py")]
    traffic = subprocess.Popen(command,
                               stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    if traffic.stdout.readline().strip() != "READY":
        raise RuntimeError("active flow warmup failed")
    counts(len(resident) + 1, 1)


def updates():
    durations = []
    for i in range(20):
        if commit:
            print("commit", file=daemon.stdin, flush=True)
            durations.append(int(response("COMMITTED ").split()[1]))
            payload = struct.pack("!I", i)
            if changed_tx.sendto(payload, changed_rx.getsockname()) != len(payload):
                raise RuntimeError("short policy probe")
            received = bool(select.select([changed_rx], [], [], .05)[0])
            if received != (i % 2 == 0):
                raise RuntimeError(("wrong policy decision", i, received))
            if received and changed_rx.recvfrom(64) != (payload, changed_tx.getsockname()):
                raise RuntimeError("stale or duplicate policy probe")
            then = time.monotonic_ns()
            rules = ctl("show", "rules")
            rule_calls.append((then, time.monotonic_ns()))
            if "RULE trust|untrust|filler510 1" not in rules.splitlines():
                raise RuntimeError(("missing changed-rule hit", i))
        else:
            then = time.monotonic_ns()
            apply("update", paths[1 - i % 2])
            durations.append(time.monotonic_ns() - then)
        time.sleep(0.01)
    if commit:
        daemon.stdin.close()
        if daemon.wait(timeout=5) != 0:
            raise RuntimeError(daemon.stdout.read())
        print("daemon commits=20 changed_permit=10 changed_deny=10")
    return durations


sent = {}
latency = {}


def cpu_ticks():
    fields = Path(f"/proc/{os.environ['ARCA_TEST_VPP_PID']}/stat").read_text().rsplit(")", 1)[1].split()
    return int(fields[11])+int(fields[12])


with concurrent.futures.ThreadPoolExecutor(1) as pool:
    initial_cpu = cpu_ticks()
    start = time.monotonic_ns()
    next_send = start
    if active:
        print("start", file=traffic.stdin, flush=True)
    job = pool.submit(updates)
    end = None
    while True:
        now = time.monotonic_ns()
        if end is None and job.done():
            durations = job.result()
            end = now
            cpu = (cpu_ticks()-initial_cpu)/os.sysconf("SC_CLK_TCK")
            print(f"vpp_cpu_pct={100*cpu*1e9/(end-start):.2f}")
            if active:
                print("stop", file=traffic.stdin, flush=True)
        if end is None and now >= next_send:
            seq = len(sent)
            sent[seq] = now
            if tx.sendto(struct.pack("!I", seq), dest) != 4:
                raise RuntimeError("short send")
            next_send += 1_000_000
        if end and (len(latency) == len(sent) or now - end > 1_000_000_000):
            break
        if select.select([rx], [], [], max(0, (next_send-now)/1e9) if not end else .01)[0]:
            data, addr = rx.recvfrom(64)
            seq, = struct.unpack("!I", data)
            if addr != peer or seq in latency:
                raise RuntimeError((addr, seq))
            latency[seq] = (time.monotonic_ns()-sent[seq])/1000
if active:
    report, _ = traffic.communicate(timeout=5)
    print(report, end="")
    if "active=8192 " not in report:
        raise RuntimeError("active traffic failed")
    measured = dict(field.split("=", 1) for field in report.split())
    active_sent = int(measured["sent"])
    if traffic.returncode:
        rows = [r for r in map(str.split, ctl("show", "sessions").splitlines())
                if r and r[0] == "SESSION" and int(r[3]) in resident]
        print(f"active_sessions={len(rows)} session_packets_after_warmup={sum(int(r[12])-1 for r in rows)}")
        raise RuntimeError("active traffic failed")
    if trace:
        report_trace(start, end)
    hits = {row[1]: int(row[2]) for row in map(str.split, ctl("show", "rules").splitlines())
            if row and row[0] == "RULE"}
    for i in range(509):
        key = resident[20000+i]
        if hits[key] != len(range(i, 8192, 509)):
            raise RuntimeError(("unexpected session recreation", key, hits[key]))
if len(sent) < 200 or len(sent) < (end-start)/1e6 * .95 or not latency:
    raise RuntimeError("insufficient UDP load or no measurements")
samples = sorted(latency.values())
print(f"updates=20 elapsed_ms={(end-start)/1e6:.2f} mean_update_ms={sum(durations)/len(durations)/1e6:.3f} "
      f"sent={len(sent)} received={len(samples)} "
      f"lost={len(sent)-len(samples)} p99_us={samples[(99*len(samples)-1)//100]:.1f} "
      f"max_us={samples[-1]:.1f} counters={counters()}")
sessions = ctl("show", "sessions")
if resident:
    actual = {int(s[3]): s[10] for s in map(str.split, sessions.splitlines())
              if s and s[0] == "SESSION" and int(s[3]) in resident}
    if actual != resident:
        raise RuntimeError(("resident session mismatch", len(actual)))
    if active:
        for row in map(str.split, sessions.splitlines()):
            if not row or row[0] != "SESSION" or int(row[3]) not in resident:
                continue
            i = int(row[3]) - 20000
            expected_packets = 1 + len(range(i, active_sent, len(resident)))
            if int(row[12]) != expected_packets or int(row[5]) != 10001+i%509:
                raise RuntimeError(("session accounting mismatch", row, expected_packets))
    print(f"resident={len(actual)} verified")
else:
    print(sessions)
if counters() != expected or len(samples) != len(sent):
    raise RuntimeError("session recreated, counters changed or loss")
if sessions.count("SESSION ") != len(resident) + 1 or "trust|untrust|probe" not in sessions:
    raise RuntimeError("unexpected sessions")
if os.environ.get("VPP_TEST_LEGACY") != "1":
    counts(len(resident) + 1, 1)
if nat:
    # A competing five-tuple cannot claim the sole port held by this session.
    other_tx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    other_tx.bind(("192.0.1.2", 42001))
    other_tx.sendto(b"conflict", dest)
    if select.select([rx], [], [], .2)[0]:
        raise RuntimeError("NAT port reused")
    tx.sendto(b"owner", dest)
    if rx.recvfrom(64) != (b"owner", peer):
        raise RuntimeError("NAT owner lost")
    print("NAT conflict=blocked owner=delivered")
    control = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    control.bind(("192.0.1.2", 42002))
    control.sendto(b"control", control_rx.getsockname())
    if control_rx.recvfrom(64) != (b"control", control.getsockname()):
        raise RuntimeError("control flow failed")
    counts(len(resident) + 2, 2)
    changed = root / "changed"
    original = root / "fw.conf" if commit else paths[0]
    changed.write_text(original.read_text().replace("probe permit", "probe deny"))
    apply("update", changed)
    counts(len(resident) + 1, 1)
    if "filler0 " not in ctl("show", "sessions"):
        raise RuntimeError("unrelated session pruned")
    apply("update", original)
    other_tx.sendto(b"reuse", dest)
    if rx.recvfrom(64) != (b"reuse", peer):
        raise RuntimeError("released NAT port unavailable")
    counts(len(resident) + 2, 2)
    print("rule change: old session pruned, port reused")
    if os.environ.get("VPP_TEST_RELOAD_IMPORT") == "1":
        # Identical repeated keys must keep the first definition authoritative.
        text = original.read_text()
        duplicate = ("RULE trust untrust trust|untrust|probe deny udp 41000 any any\n"
                     "SNAT translate trust untrust udp 41000 any any 192.0.2.1 45002 45002\n")
        changed.write_text(text + duplicate)
        apply("update", changed)
        counts(2, 2)
        apply("update", original)
        counts(2, 2)
        changed.write_text(text.replace("45000 45000", "45002 45002"))
        apply("update", changed)
        counts(1, 1)
        tx.sendto(b"new-port", dest)
        if rx.recvfrom(64) != (b"new-port", (peer[0], 45002)):
            raise RuntimeError("changed NAT mapping not applied")
        counts(2, 2)
        changed.write_text("".join(line for line in text.splitlines(True)
                                   if not line.startswith("SNAT translate ")))
        apply("update", changed)
        counts(1, 1)
        tx.sendto(b"no-nat", dest)
        if rx.recvfrom(64) != (b"no-nat", tx.getsockname()):
            raise RuntimeError("removed NAT mapping still active")
        changed.write_text("".join(line for line in text.splitlines(True)
                                   if "trust|untrust|probe " not in line))
        apply("load", changed)
        counts(1, 1)
        if " filler0 " not in ctl("show", "sessions"):
            raise RuntimeError("unrelated session lost on full load")
        apply("update", original)
        if counters() != (0, 0):
            raise RuntimeError("stale counter after full load and rule re-add")
        tx.sendto(b"restored", dest)
        if rx.recvfrom(64) != (b"restored", peer) or counters() != (1, 1):
            raise RuntimeError("restored rule or NAT count mismatch")
        reduced = "".join(line for line in text.splitlines(True)
                          if "trust|untrust|probe " not in line and not line.startswith("SNAT translate "))
        changed.write_text(reduced)
        apply("update", changed)
        counts(1, 1)
        apply("update", original)
        if counters() != (0, 0):
            raise RuntimeError("deleted counters reused after incremental re-add")
        print("full load and incremental re-add reset counters")
        print("first-match, NAT change/removal and full-load rule removal verified")
