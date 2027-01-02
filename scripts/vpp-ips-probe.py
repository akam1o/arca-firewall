"""Private lab only: answer one delayed verdict per fresh flow and measure delivery."""
import json
import os
import select
from pathlib import Path
import socket
import subprocess
import sys
import time


def probe(src, dst, packet, verdict, dnat=False, policy=None, fault=None, port=None):
    allow = verdict == "allow"
    port = port or ("41100" if allow else "41101")
    if packet == "udp":
        args = [os.environ["ARCA_TEST_UDP_HELPER"], src, dst, port, verdict]
        proto, sport = "udp", "42000"
    else:
        args = [os.environ["ARCA_TEST_TCP_HELPER"], src, dst, str(int(allow)),
                "silent", "42500", src, "42500", port]
        proto, sport = "tcp", "42500"
    rule = "ips"
    if dnat:
        rule = "dnat-" + proto
        port = "41005"
        sport = "42600" if allow else "42601"
        public = ["198.51.100.40", "41004"]
        if packet == "udp":
            args = [args[0], src, dst, port, verdict, src, sport, *public, sport]
        else:
            args = [args[0], src, dst, str(int(allow)), "fin-server", sport, src, sport, port, *public]
    family = "6" if ":" in src else "4"
    with subprocess.Popen([sys.executable, *args], stdout=subprocess.PIPE, text=True) as proc:
        with server.accept()[0] as conn:
            conn.settimeout(1)
            with conn.makefile("rb") as stream:
                request = stream.readline(1024).decode().split()
            if request != ["CHECK", family, proto, src, sport, dst, port, "trust", "untrust", "trust|untrust|" + rule]:
                raise RuntimeError(request)
            time.sleep(0.02)
            if fault == "timeout":
                if conn.recv(1):
                    raise RuntimeError("expected timeout and EOF")
            elif fault == "disconnect":
                pass
            elif fault == "deny":
                conn.sendall(b"DROP\n")
            else:
                conn.sendall(b"ALLOW\n" if allow else b"DROP\n")
        output = proc.communicate(timeout=2)[0].strip()
        if proc.returncode:
            raise RuntimeError((args, proc.returncode))
    received = int(output) if packet == "udp" else int(output.split()[1].split("=")[1])
    if policy:
        print("IPS_FAILURE", mode, family, packet, policy, fault, output, flush=True)
        if received != int(allow):
            raise RuntimeError((policy, fault, args, output))
        return
    if dnat:
        if received != int(allow):
            raise RuntimeError((args, output))
        print("IPS_DNAT", packet, verdict, output, flush=True)
        return
    print("IPS_RESULT", json.dumps(dict(family="ipv"+family, mode=mode, packet=packet,
          verdict=verdict, sent=1, received=received, dropped=1-received)), flush=True)


def ctl(*args):
    return subprocess.check_output(["vppctl", "-s", str(directory / "cli.sock"),
                                    "arca-fw", *args], text=True, timeout=2)


def buffer(**expected):
    line = next(s for s in ctl("show", "inline").splitlines() if s.startswith("IPS_BUFFER "))
    actual = dict(item.split("=") for item in line.split()[1:])
    print(line, flush=True)
    if any(int(actual[k]) != v for k, v in expected.items()):
        raise RuntimeError((actual, expected))
    return {k: int(v) for k, v in actual.items()}


def failure_policies():
    original = (directory / "fw.conf").read_text()
    path = directory / "failure.conf"
    for index, policy in enumerate(("pass", "drop")):
        path.write_text(original.replace("INLINE_FAILURE drop", "INLINE_FAILURE " + policy)
                        .replace("INLINE_TIMEOUT_MS 500", "INLINE_TIMEOUT_MS 120"))
        if not ctl("update", str(path)).startswith("OK"):
            raise RuntimeError("policy update failed")
        def counts():
            line = next(s for s in ctl("show", "inline").splitlines() if s.startswith("INLINE "))
            fields = dict(item.split("=") for item in line.split()[1:])
            if fields["failure"] != policy or fields["timeout_ms"] != "120":
                raise RuntimeError(line)
            return int(fields["failures"]), int(fields["timeouts"])
        failures, timeouts = counts()
        before = buffer(held=0, bytes=0)
        for src, dst in [("192.0.1.2", "192.0.2.2"), ("2001:db8:1::2", "2001:db8:2::2")]:
            for packet in ("udp", "syn"):
                for i, fault in enumerate(("timeout", "disconnect", "deny")):
                    allow = policy == "pass" and fault != "deny"
                    probe(src, dst, packet, "allow" if allow else "deny", policy=policy,
                          fault=fault, port=str(41200 + index * 10 + i))
        if counts() != (failures + 8, timeouts + 4):
            raise RuntimeError(("failure counter mismatch", counts(), failures, timeouts))
        buffer(held=0, bytes=0, expired=before["expired"] + 4,
               resumed=before["resumed"] + (8 if policy == "pass" else 0),
               denied=before["denied"] + (4 if policy == "pass" else 8))
        path.write_text(path.read_text().replace("INLINE_TIMEOUT_MS 120", "INLINE_TIMEOUT_MS 50"))
        if not ctl("update", str(path)).startswith("OK"):
            raise RuntimeError("short timeout update failed")
        probe("192.0.1.2", "192.0.2.2", "udp", "allow" if policy == "pass" else "deny",
              policy=policy, fault="timeout", port=str(41230 + index))
        buffer(held=0, bytes=0, expired=before["expired"] + 5)
        print("PASS: IPS failure-policy", policy, mode)


def check_alarms(phase):
    result = subprocess.check_output([os.environ["VPP_TEST_DAEMON"], "-test.v",
                                      "-test.run=^TestIPSAlarmsLive$"],
                                     env=dict(os.environ, ARCA_IPS_ALARM=phase), text=True)
    if "--- PASS: TestIPSAlarmsLive " not in result:
        raise RuntimeError(result)
    print(result, flush=True)


def lifecycle():
    # Keep the same five-tuple on one RX queue, including after update.
    import ctypes
    def endpoint(ns, ip, port):
        with open("/run/netns/" + ns, "rb", buffering=0) as handle:
            if ctypes.CDLL(None).setns(handle.fileno(), 0):
                raise RuntimeError(ns)
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind((ip, port))
        return sock

    rx = endpoint("peer2", "192.0.2.2", 41102)
    if sys.argv[1:] == ["alarms"]:
        # Hash all requests to one verdict worker. Keep its socket blocked
        # until both the buffer and queue reach their per-worker limits.
        sockets = [endpoint("peer1", "192.0.1.2", p) for p in range(43008, 43264, 4)]
        for i, sock in enumerate(sockets, 1):
            if sock.sendto(b"load", rx.getsockname()) != 4:
                raise RuntimeError("short send")
            if i in (52, 64):
                end = time.monotonic() + .25
                while f"INLINE_QUEUE pending={i} " not in ctl("show", "inline"):
                    if time.monotonic() >= end:
                        raise RuntimeError(ctl("show", "inline"))
                check_alarms("WARNING" if i == 52 else "CRITICAL")
        with server.accept()[0] as blocked:
            blocked.settimeout(.2)
            if not blocked.recv(1024).startswith(b"CHECK "):
                raise RuntimeError("missing inspection request")
            if not ctl("update", str(directory / "fw.conf")).startswith("OK"):
                raise RuntimeError("reload failed")
            blocked.sendall(b"ALLOW\n")
        end = time.monotonic() + .3
        while "INLINE_QUEUE pending=0 " not in ctl("show", "inline"):
            if time.monotonic() >= end:
                raise RuntimeError("stale queue")
        check_alarms("clear")
        buffer(held=0, bytes=0, cleared=64)
        if select.select([rx], [], [], .05)[0]:
            raise RuntimeError("unexpected stale delivery")
        return
    tx = endpoint("peer1", "192.0.1.2", 42501)
    def send():
        if tx.sendto(b"held", rx.getsockname()) != 4:
            raise RuntimeError("short send")

    def request():
        conn = server.accept()[0]
        conn.settimeout(1)
        with conn.makefile("rb") as stream:
            if stream.readline(1024).split() != b"CHECK 4 udp 192.0.1.2 42501 192.0.2.2 41102 trust untrust trust|untrust|ips".split():
                raise RuntimeError("unexpected request")
        return conn

    send()
    with request() as old:
        buffer(held=1)
        if not ctl("update", str(directory / "fw.conf")).startswith("OK"):
            raise RuntimeError("update failed")
        buffer(held=0, bytes=0, cleared=1)
        send()
        time.sleep(0.02)
        buffer(held=1)
        old.sendall(b"ALLOW\n")
    with request() as fresh:
        fresh.sendall(b"DROP\n")
    time.sleep(0.05)
    buffer(held=0, denied=5 + extra, resumed=4 + extra)
    if select.select([rx], [], [], 0)[0]:
        raise RuntimeError("stale verdict delivered")
    if not ctl("update", str(directory / "fw.conf")).startswith("OK"):
        raise RuntimeError("update failed")
    send()
    with request() as first:
        for _ in range(31):
            send()
        time.sleep(0.05)
        buffer(held=32)
        duplicates = []
        while select.select([server], [], [], 0)[0]:
            duplicates.append(request())
        print(f"IPS_BURST sent=32 concurrent_checks={1 + len(duplicates)}", flush=True)
        for conn in duplicates:
            conn.close()
        if duplicates:
            raise RuntimeError("multiple simultaneous verdicts for one flow")
        first.sendall(b"DROP\n")
    time.sleep(0.05)
    buffer(held=0, bytes=0, denied=37 + extra, resumed=4 + extra)
    if select.select([rx, server], [], [], 0)[0]:
        raise RuntimeError("denied burst delivered or queried again")
    # Four consecutive aligned source ports address four different workers.
    # Require all requests before answering any of them.
    clients = [endpoint("peer1", "192.0.1.2", port) for port in range(42504, 42508)]
    for sock in clients:
        sock.sendto(b"parallel", rx.getsockname())
    conns = [server.accept()[0] for _ in clients]
    ports = set()
    for conn in conns:
        conn.settimeout(1)
        with conn.makefile("rb") as stream:
            ports.add(int(stream.readline(1024).split()[4]))
    if ports != {sock.getsockname()[1] for sock in clients}:
        raise RuntimeError(ports)
    buffer(held=4)
    if "INLINE_QUEUE pending=4 queue_drops=0" not in ctl("show", "inline"):
        raise RuntimeError("missing in-flight requests")
    for conn in conns:
        conn.sendall(b"DROP\n")
        conn.close()
    time.sleep(0.05)
    buffer(held=0, denied=41 + extra, resumed=4 + extra)
    if select.select([rx, server], [], [], 0)[0]:
        raise RuntimeError("parallel deny delivered or queried again")
    print("IPS_PARALLEL concurrent_checks=4 delivered=0")
    if not ctl("update", str(directory / "fw.conf")).startswith("OK"):
        raise RuntimeError("update failed")
    for _ in range(65):
        send()
    with request():
        time.sleep(0.05)
        buffer(held=64, drops=1)
        time.sleep(0.6)
        buffer(held=0, bytes=0, drops=1, resumed=4 + extra, expired=64)
    if select.select([rx], [], [], 0)[0]:
        raise RuntimeError("expired packet delivered")
    if not ctl("update", str(directory / "fw.conf")).startswith("OK"):
        raise RuntimeError("update failed")
    # Same hash worker. Queueing and socket I/O must share the 500 ms budget.
    delayed = endpoint("peer1", "192.0.1.2", 42509)
    send()
    with request() as slow:
        delayed.sendto(b"old", rx.getsockname())
        time.sleep(0.30)
        slow.sendall(b"DROP\n")
    with server.accept()[0] as late:
        late.settimeout(1)
        with late.makefile("rb") as stream:
            if stream.readline(1024).split()[4] != b"42509":
                raise RuntimeError("unexpected delayed flow")
        time.sleep(0.30)
        try:
            late.sendall(b"ALLOW\n")
        except (BrokenPipeError, ConnectionResetError):
            pass
    time.sleep(0.05)
    delayed.sendto(b"fresh", rx.getsockname())
    ready = select.select([rx, server], [], [], 0.25)[0]
    if rx in ready or server not in ready:
        raise RuntimeError(("expired allow reused", rx.recv(64) if rx in ready else "no check"))
    with server.accept()[0] as fresh:
        fresh.settimeout(1)
        with fresh.makefile("rb") as stream:
            if stream.readline(1024).split()[4] != b"42509":
                raise RuntimeError("unexpected fresh flow")
        fresh.sendall(b"DROP\n")
    if select.select([rx], [], [], 0.1)[0]:
        raise RuntimeError("late delivery")
    buffer(held=0, bytes=0, expired=65, denied=43 + extra, resumed=4 + extra)
    print("IPS_DEADLINE fresh_check=1 delivered=0")
    if not ctl("update", str(directory / "fw.conf")).startswith("OK"):
        raise RuntimeError("update failed")
    # A partial reply must not restart the socket timeout.
    send()
    with request() as partial:
        time.sleep(0.30)
        partial.sendall(b"ALL")
        if not select.select([partial], [], [], 0.35)[0] or partial.recv(1):
            raise RuntimeError("partial response extended verdict deadline")
    send()
    with request() as fresh:
        fresh.sendall(b"DROP\n")
    if select.select([rx], [], [], 0.1)[0]:
        raise RuntimeError("partial response delivered")
    buffer(held=0, bytes=0, expired=66, denied=44 + extra, resumed=4 + extra)
    print("IPS_PARTIAL fresh_check=1 delivered=0")
    if os.environ.get("VPP_TEST_IPS_SKEW") == "1":
        # The low two FNV bits select the socket thread. These source
        # ports have equal low bits after hashing both port bytes.
        ports = list(range(43008, 43264, 4)) + [44032]
        burst = [endpoint("peer1", "192.0.1.2", p) for p in ports]
        start = time.monotonic_ns()
        for sock in burst:
            if sock.sendto(b"skew", rx.getsockname()) != 4:
                raise RuntimeError("short skew send")
        with server.accept()[0] as blocked:
            blocked.settimeout(.2)
            if not blocked.recv(1024).startswith(b"CHECK "):
                raise RuntimeError("missing skew request")
            while "INLINE_QUEUE pending=64 queue_drops=1" not in ctl("show", "inline"):
                if time.monotonic_ns()-start > 250_000_000:
                    raise RuntimeError(ctl("show", "inline"))
            full_us = (time.monotonic_ns()-start)/1000
            buffer(held=64)
            if not ctl("update", str(directory / "fw.conf")).startswith("OK"):
                raise RuntimeError("update failed")
            blocked.sendall(b"ALLOW\n")
        time.sleep(.05)
        buffer(held=0, bytes=0)
        if ("INLINE_QUEUE pending=0 queue_drops=1" not in ctl("show", "inline")
                or select.select([server, rx], [], [], .05)[0]):
            raise RuntimeError("stale requests or delivery after reload")
        print(f"IPS_SKEW pending=64 overflow=1 delivered=0 full_us={full_us:.1f}")
    print("PASS: IPS lifecycle", mode)


directory = Path(os.environ["ARCA_TEST_TRAFFIC_DIR"])
if directory != Path("/run/arca-traffic"):
    raise RuntimeError("requires isolated VPP")
mode = "bridged" if os.environ["VPP_TEST_BRIDGE"] == "1" else "routed"
extra = 2 if mode == "routed" else 0
with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
    if sys.argv[1:] in (["lifecycle"], ["dnat"], ["failure"]):
        (directory / "verdict.sock").unlink()
    server.bind(str(directory / "verdict.sock"))
    server.listen()
    server.settimeout(2)
    if sys.argv[1:] == ["failure"]:
        failure_policies()
        sys.exit(0)
    if sys.argv[1:] == ["dnat"]:
        for packet in ("udp", "syn"):
            for verdict in ("deny", "allow"):
                probe("192.0.1.2", "192.0.2.2", packet, verdict, dnat=True)
        buffer(held=0, bytes=0, resumed=6, denied=6, drops=0, expired=0)
        sys.exit(0)
    if sys.argv[1:] in (["lifecycle"], ["alarms"]):
        lifecycle()
        sys.exit(0)
    for pair in [("192.0.1.2", "192.0.2.2"), ("2001:db8:1::2", "2001:db8:2::2")]:
        for packet in ("udp", "syn"):
            for verdict in ("allow", "deny"):
                probe(*pair, packet, verdict)
