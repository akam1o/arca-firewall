"""Controlled lease handoff between two isolated VPP processes."""
import ctypes
import json
import os
import urllib.request
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import time

root = Path(sys.argv[1])
a, b = root, root / "b"


def ctl(node, *args):
    return subprocess.check_output(["vppctl", "-s", node / "cli.sock",
                                    "arca-fw", *args], text=True, timeout=3).strip()


def apply(node, *args):
    result = ctl(node, *args)
    if result != "OK":
        raise RuntimeError((node, args, result))


def endpoint(i, port):
    with open(f"/run/netns/peer{i}", "rb") as ns:
        if ctypes.CDLL(None, use_errno=True).setns(ns.fileno(), 0):
            raise OSError(ctypes.get_errno(), "setns")
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((f"192.0.{i}.2", port))
    s.settimeout(.2)
    return s


cfg = root / "fw.conf"
cfg.write_text(cfg.read_text().split("QOS_LINE")[0] +
               "SNAT translate trust untrust udp 41000 any any 192.0.2.1 45000 45000\n")
remote = os.environ.get("VPP_TEST_REMOTE_PAIR")
# The managers and the witness refuse to run without a shared token. Both
# hosts of a remote run receive the same one from vpp-remote-pair.py.
token = os.environ["ARCA_PAIR_TOKEN"] if remote else os.environ.get("ARCA_PAIR_TOKEN") or secrets.token_hex(16)
auth = {"Authorization": "Bearer "+token}
for node in ((a,) if remote else (b, a)):
    apply(node, "lease", "0")
    apply(node, "load", cfg)
with open("/proc/self/ns/net", "rb") as original:
    tx = endpoint(1, 42000)
    rx = endpoint(2, 41000)
    if ctypes.CDLL(None, use_errno=True).setns(original.fileno(), 0):
        raise OSError(ctypes.get_errno(), "restore netns")
peer = ("192.0.2.1", 45000)


def exchange(payload):
    tx.sendto(payload, rx.getsockname())
    if rx.recvfrom(64) != (payload, peer):
        raise RuntimeError("unexpected SNAT delivery")
    rx.sendto(payload, peer)
    if tx.recvfrom(64) != (payload, rx.getsockname()):
        raise RuntimeError("unexpected reverse delivery")


def automatic():
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    children = []

    def status(path):
        request = urllib.request.Request("http://127.0.0.1:"+path, headers=auth)
        with urllib.request.urlopen(request, timeout=.5) as response:
            return json.load(response)

    def until(check):
        deadline = time.monotonic()+8
        while time.monotonic() < deadline:
            try:
                if check():
                    return
            except urllib.error.URLError:
                pass
            time.sleep(.05)
        raise RuntimeError("HA transition timed out")

    try:
        children.append(subprocess.Popen([os.environ["VPP_TEST_WITNESS"], "-listen", "127.0.0.1:9500"],
                                         env=dict(os.environ, ARCA_WITNESS_TOKEN=token)))
        until(lambda: "holder" in status("9500/lease/status"))
        for node, name, role, port, peer_port in ((a, "a", "active", "9501", "9502"),
                                                  (b, "b", "standby", "9502", "9501")):
            env = dict(os.environ, ARCA_PAIR_CLI=str(node/"cli.sock"), ARCA_PAIR_ID=name,
                       ARCA_PAIR_ROLE=role, ARCA_PAIR_ADDR="127.0.0.1:"+port,
                       ARCA_PAIR_PEER="http://127.0.0.1:"+peer_port, ARCA_PAIR_TOKEN=token)
            children.append(subprocess.Popen([env["VPP_TEST_HA"], "-test.run=^TestPairManagerLive$", "-test.v"], env=env))
        until(lambda: status("9500/lease/status")["holder"] == "a" and
              status("9501/ha/status")["active"] and not status("9502/ha/status")["active"])
        exchange(b"initial")
        mapping = "SYNC udp 192.0.1.2 42000 192.0.2.2 41000 192.0.2.1 45000 "
        until(lambda: ctl(b, "export", "sessions").startswith(mapping))
        until(lambda: all(status(port + "/ha/status")["sync"] == "current" for port in ("9501", "9502")))
        print("HA_SYNC active=current standby=current")
        start = time.monotonic()
        children[1].kill()
        children[1].wait()
        time.sleep(3.3)
        tx.sendto(b"fenced", rx.getsockname())
        try:
            raise RuntimeError(("failed fencing", rx.recvfrom(64)))
        except socket.timeout:
            pass
        until(lambda: status("9500/lease/status")["holder"] == "b" and status("9502/ha/status")["active"])
        before = packets(a), packets(b)
        exchange(b"resumed")
        elapsed = time.monotonic()-start
        for i in range(32):
            exchange(bytes([i]))
        if (packets(a), packets(b)) != (before[0], before[1]+66) or elapsed >= 8:
            raise RuntimeError("unexpected forwarding after election")
        print(f"Witness a->b fenced=1 roundtrips=33 old_delta=0 elapsed_ms={elapsed*1000:.3f}")
    finally:
        for proc in reversed(children):
            proc.kill()
            proc.wait()


def packets(node):
    rows = ctl(node, "show", "sessions").splitlines()
    if len(rows) != 2 or rows[0].split()[6:8] != ["192.0.2.1", "45000"]:
        raise RuntimeError(rows)
    return int(rows[0].split()[12])


def remote_pair(role):
    # The caller supplies SSH stream-local forwards in private working
    # directories. No HA or witness listener binds to the management NIC.
    if role not in ("active", "standby"):
        raise ValueError(role)
    primary = role == "active"
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    # Debian 13 socat uses AI_ADDRCONFIG, which ignores loopback-only IPv4.
    subprocess.run(["ip", "link", "add", "lab0", "type", "dummy"], check=True)
    subprocess.run(["ip", "addr", "add", "192.0.2.254/32", "dev", "lab0"], check=True)
    subprocess.run(["ip", "link", "set", "lab0", "up"], check=True)
    for port in (9500, 9502, 9503):
        local = f"127.0.0.1:{port}"
        if primary:
            args = [f"TCP-LISTEN:{port},bind=127.0.0.1,reuseaddr,fork", f"UNIX-CONNECT:{port}.sock"]
        else:
            owner = int(os.environ["SUDO_UID"])
            args = [f"UNIX-LISTEN:{port}.sock,fork,mode=0600,user={owner}", f"TCP:{local}"]
        subprocess.Popen(["socat", *args])

    def status(port, path):
        request = urllib.request.Request(f"http://127.0.0.1:{port}/{path}", headers=auth)
        with urllib.request.urlopen(request, timeout=1) as r:
            return json.load(r)

    def until(check):
        deadline = time.monotonic()+12
        while time.monotonic() < deadline:
            try:
                if check():
                    return
            except OSError:
                pass
            time.sleep(.05)
        raise RuntimeError("remote transition timeout")

    if not primary:
        listener = socket.socket()
        listener.bind(("127.0.0.1", 9503))
        listener.listen()
        listener.settimeout(15)
        subprocess.Popen([os.environ["VPP_TEST_WITNESS"], "-listen", "127.0.0.1:9500"],
                         env=dict(os.environ, ARCA_WITNESS_TOKEN=token))
        until(lambda: status(9500, "lease/status")["holder"] == "a")
    else:
        until(lambda: "holder" in status(9500, "lease/status"))
    env = dict(os.environ, ARCA_PAIR_CLI=str(root/"cli.sock"), ARCA_PAIR_ID="a" if primary else "b",
               ARCA_PAIR_ROLE=role, ARCA_PAIR_ADDR="127.0.0.1:9501" if primary else "127.0.0.1:9502",
               ARCA_PAIR_PEER="http://127.0.0.1:9502" if primary else "", ARCA_PAIR_TOKEN=token)
    manager = subprocess.Popen([env["VPP_TEST_HA"], "-test.run=^TestPairManagerLive$", "-test.v"], env=env)
    if primary:
        until(lambda: status(9501, "ha/status")["active"] and not status(9502, "ha/status")["active"])
        exchange(b"initial")
        control = socket.create_connection(("127.0.0.1", 9503), timeout=12)
        if control.recv(1) != b"S":
            raise RuntimeError("standby did not confirm sync")
        before = packets(root)
        start = time.monotonic()
        manager.kill()
        manager.wait()
        control.sendall(b"K")
        time.sleep(3.3)
        tx.sendto(b"fenced", rx.getsockname())
        try:
            raise RuntimeError(("old node forwarded", rx.recvfrom(64)))
        except socket.timeout:
            pass
        if control.recv(1) != b"R":
            raise RuntimeError("no reverse delivery confirmation")
        elapsed = time.monotonic()-start
        if elapsed >= 8 or status(9500, "lease/status")["holder"] != "b":
            raise RuntimeError("invalid election")
        tx.sendto(b"old", rx.getsockname())
        try:
            raise RuntimeError(("old node resumed", rx.recvfrom(64)))
        except socket.timeout:
            pass
        if packets(root) != before:
            raise RuntimeError("old session advanced")
        control.sendall(b"A")
        print(f"remote fenced=2 old_delta=0 reverse_confirm_ms={elapsed*1000:.3f}")
    else:
        control, _ = listener.accept()
        control.settimeout(12)
        until(lambda: ctl(root, "export", "sessions").startswith(
            "SYNC udp 192.0.1.2 42000 192.0.2.2 41000 192.0.2.1 45000 "))
        control.sendall(b"S")
        if control.recv(1) != b"K":
            raise RuntimeError("missing kill confirmation")
        until(lambda: status(9500, "lease/status")["holder"] == "b" and status(9502, "ha/status")["active"])
        before = packets(root)
        rx.sendto(b"reverse", peer)
        if tx.recvfrom(64) != (b"reverse", rx.getsockname()):
            raise RuntimeError("standby reverse NAT failed")
        control.sendall(b"R")
        for i in range(33):
            exchange(bytes([i]))
        if packets(root) != before+67 or control.recv(1) != b"A":
            raise RuntimeError("standby counter or fencing mismatch")
        manager.kill()
        manager.wait()
        print("remote reverse=1 roundtrips=33 new_delta=67")


if remote:
    remote_pair(remote)
    sys.exit(0)

if os.environ.get("VPP_TEST_WITNESS"):
    automatic()
    sys.exit(0)

apply(a, "lease", "30")
exchange(b"initial")
rows = ctl(a, "export", "sessions").splitlines()
if len(rows) != 2 or not rows[0].startswith("SYNC udp 192.0.1.2 42000 192.0.2.2 41000 192.0.2.1 45000 "):
    raise RuntimeError(rows)
snapshot = root / "snapshot"
snapshot.write_text(rows[0] + "\n")
apply(b, "import", "sessions", snapshot)
if ctl(b, "export", "sessions").split()[:11] != rows[0].split()[:11]:
    raise RuntimeError("standby mapping mismatch")


for old, new in ((a, b), (b, a)):
    before = packets(old), packets(new)
    start = time.monotonic()
    apply(old, "lease", "0")
    tx.sendto(b"fenced", rx.getsockname())
    rx.settimeout(.05)
    try:
        raise RuntimeError(("both fenced", rx.recvfrom(64)))
    except socket.timeout:
        pass
    rx.settimeout(.2)
    apply(new, "lease", "30")
    exchange(b"resumed")
    elapsed = time.monotonic() - start
    for i in range(32):
        exchange(bytes([i]))
    after = packets(old), packets(new)
    if after != (before[0], before[1]+66) or elapsed >= 1:
        raise RuntimeError((before, after, elapsed))
    print(f"handoff {old.name}->{new.name} fenced=1 roundtrips=33 elapsed_ms={elapsed*1000:.3f}")
