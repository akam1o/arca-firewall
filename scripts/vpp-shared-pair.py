"""Isolated L2 fanout: one endpoint pair and witness, two remote VPP nodes."""
import ctypes
import json
import os
from pathlib import Path
import select
import socket
import struct
import subprocess
import sys
import threading
import time
import urllib.request


def check(ok, message):
    if not ok:
        raise RuntimeError(message)


def until(fn):
    end = time.monotonic()+12
    while time.monotonic() < end:
        try:
            if fn():
                return
        except OSError:
            pass
        time.sleep(.05)
    raise RuntimeError("transition timed out")


# The managers and the witness refuse to run without a shared token.
# vpp-shared-run.py hands the same one to the hub and to both nodes.
token = os.environ["ARCA_PAIR_TOKEN"]


def status(path):
    request = urllib.request.Request("http://127.0.0.1:"+path, headers={"Authorization": "Bearer "+token})
    with urllib.request.urlopen(request, timeout=1) as r:
        return json.load(r)


def namespace(path):
    with open(path, "rb") as f:
        if ctypes.CDLL(None, use_errno=True).setns(f.fileno(), 0):
            raise OSError(ctypes.get_errno(), path)


def unix_listener(path):
    s = socket.socket(socket.AF_UNIX)
    s.bind(path)
    os.chmod(path, 0o600)
    os.chown(path, int(os.environ["SUDO_UID"]), -1)
    s.listen()
    s.settimeout(18)
    return s


def proxy(port, server):
    local = f"127.0.0.1:{port}"
    if server:
        args = [f"UNIX-LISTEN:{port}.sock,fork,mode=0600,user={int(os.environ['SUDO_UID'])}", f"TCP:{local}"]
    else:
        args = [f"TCP-LISTEN:{port},bind=127.0.0.1,reuseaddr,fork", f"UNIX-CONNECT:{port}.sock"]
    subprocess.Popen(["socat", *args])


def relay(wire, links):
    # One reader/writer per stream. A frame from either endpoint is copied
    # to both firewalls. Only the lease holder may send a response.
    while True:
        for s in select.select([wire, *links], [], [])[0]:
            if s is wire:
                header = wire.recv(3, socket.MSG_WAITALL)
                if not header:
                    return
                index, size = struct.unpack("!BH", header)
                frame = wire.recv(size, socket.MSG_WAITALL)
                check(14 <= size <= 1514 and len(frame) == size, "short frame")
                links[index].send(frame)
            else:
                frame, addr = s.recvfrom(2048)
                if addr[2] != socket.PACKET_OUTGOING:
                    wire.sendall(struct.pack("!BH", links.index(s), len(frame))+frame)


def port(name):
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800))
    s.bind((name, 0))
    return s


def start_relay(wire, links):
    threading.Thread(target=relay, args=(wire, links), daemon=True).start()


def node(role):
    primary = role == "a"
    proxy(9500, False)
    proxy(9502, not primary)
    root = Path("/run/arca-traffic")

    def ctl(*args):
        return subprocess.check_output(["vppctl", "-s", root/"cli.sock", "arca-fw", *args],
                                       timeout=3, text=True).strip()

    cfg = root/"fw.conf"
    cfg.write_text(cfg.read_text().split("QOS_LINE")[0] +
                   "RULE trust untrust trust|untrust|stream permit tcp 41001 any any\n"
                   "SNAT translate trust untrust udp 41000 any any 192.0.2.1 45000 45000\n"
                   "SNAT stream trust untrust tcp 41001 any any 192.0.2.1 45001 45001\n")
    check(ctl("lease", "0") == "OK" and ctl("load", cfg) == "OK", "policy load")
    links = []
    for i in (1, 2):
        subprocess.run(["ip", "-n", f"peer{i}", "-4", "addr", "flush", "dev", "eth0"], check=True)
        namespace(f"/run/netns/peer{i}")
        links.append(port("eth0"))
        namespace("/proc/1/ns/net")
    wire = socket.socket(socket.AF_UNIX)
    wire.connect("frames.sock")
    start_relay(wire, links)
    ctrl = socket.socket(socket.AF_UNIX)
    ctrl.settimeout(18)
    ctrl.connect("control.sock")
    check(ctrl.recv(1) == b"G", "start")
    env = dict(os.environ, ARCA_PAIR_CLI=str(root/"cli.sock"), ARCA_PAIR_ID=role,
               ARCA_PAIR_ROLE="active" if primary else "standby",
               ARCA_PAIR_ADDR="127.0.0.1:9501" if primary else "127.0.0.1:9502",
               ARCA_PAIR_PEER="http://127.0.0.1:9502" if primary else "")
    manager = subprocess.Popen(["./ha.test", "-test.run=^TestPairManagerLive$", "-test.v"], env=env)
    url = ("9501" if primary else "9502")+"/ha/status"
    until(lambda: status(url)["active"] == primary)
    ctrl.sendall(b"Y")

    def packets():
        rows = [r.split() for r in ctl("show", "sessions").splitlines() if r.startswith("SESSION ")]
        check(len(rows) == 2, rows)
        return {r[1]: int(r[12]) for r in rows}

    if primary:
        check(ctrl.recv(1) == b"K", "kill")
        manager.kill()
        manager.wait()
        before = packets()
        ctrl.sendall(b"K")
    else:
        def synced():
            rows = ctl("export", "sessions")
            return all(f"SYNC {proto} 192.0.1.2 4200{i} 192.0.2.2 4100{i} 192.0.2.1 4500{i} " in rows
                       for i, proto in enumerate(("udp", "tcp")))
        until(synced)
        ctrl.sendall(b"S")
        until(lambda: status(url)["active"])
        before = packets()
        ctrl.sendall(b"P")
    check(ctrl.recv(1) == b"E", "completion")
    after = packets()
    if primary:
        check(before == after, (before, after))
    else:
        check(after["udp"]-before["udp"] == 67 and after["tcp"] > before["tcp"], (before, after))
        manager.kill()
        manager.wait()
    print(role, before, after, flush=True)
    ctrl.sendall(b"X")


def hub():
    proxy(9500, True)
    subprocess.Popen(["./witness", "-listen", "127.0.0.1:9500"], env=dict(os.environ, ARCA_WITNESS_TOKEN=token))
    endpoints = []
    for i in (1, 2):
        name = f"peer{i}"
        subprocess.run(["ip", "netns", "add", name], check=True)
        subprocess.run(["ip", "link", "add", f"edge{i}", "type", "veth", "peer", "name", "eth0",
                        "netns", name], check=True)
        subprocess.run(["ip", "link", "set", f"edge{i}", "up"], check=True)
        namespace(f"/run/netns/{name}")
        for args in (["link", "set", "eth0", "address", f"02:00:00:00:0{i}:02", "up"],
                     ["addr", "add", f"192.0.{i}.2/24", "dev", "eth0"],
                     ["neigh", "replace", f"192.0.{i}.1", "lladdr", f"02:00:00:00:0{i}:01",
                      "nud", "permanent", "dev", "eth0"],
                     ["route", "add", "default", "via", f"192.0.{i}.1"]):
            subprocess.run(["ip", *args], check=True)
        subprocess.run(["./ethtool", "-K", "eth0", "tx", "off"], check=True, stdout=subprocess.DEVNULL)
        for j, kind in enumerate((socket.SOCK_DGRAM, socket.SOCK_STREAM)):
            s = socket.socket(socket.AF_INET, kind)
            s.settimeout(2)
            s.bind((f"192.0.{i}.2", 43000-i*1000+j))
            endpoints.append(s)
        namespace("/proc/1/ns/net")
    tx, client, rx, server = endpoints
    listeners = {name: unix_listener(name+".sock") for name in ("a-frames", "a-control", "b-frames", "b-control")}
    print("HUB_READY", flush=True)
    controls = []
    for role in ("a", "b"):
        wire, _ = listeners[role+"-frames"].accept()
        start_relay(wire, [port("edge1"), port("edge2")])
        ctrl, _ = listeners[role+"-control"].accept()
        ctrl.settimeout(12)
        ctrl.sendall(b"G")
        check(ctrl.recv(1) == b"Y", "manager readiness")
        controls.append(ctrl)
    a, b = controls

    def exchange(data):
        tx.sendto(data, rx.getsockname())
        check(rx.recvfrom(64) == (data, ("192.0.2.1", 45000)), "SNAT")
        rx.sendto(data, ("192.0.2.1", 45000))
        check(tx.recvfrom(64) == (data, rx.getsockname()), "reverse NAT")

    check(status("9500/lease/status")["holder"] == "a", "initial lease")
    exchange(b"initial")
    server.listen()
    client.connect(server.getsockname())
    conn, peer = server.accept()
    conn.settimeout(2)
    check(peer == ("192.0.2.1", 45001), peer)
    client.sendall(b"A")
    check(conn.recv(1) == b"A", "TCP initial")
    check(b.recv(1) == b"S", "sync")
    time.sleep(.4)
    start = time.monotonic()
    a.sendall(b"K")
    check(a.recv(1) == b"K", "kill ack")
    time.sleep(3.3)
    tx.sendto(b"blocked", rx.getsockname())
    check(not select.select([rx], [], [], .2)[0], "fence")
    check(b.recv(1) == b"P" and status("9500/lease/status")["holder"] == "b", "promotion")
    rx.sendto(b"reverse", ("192.0.2.1", 45000))
    check(tx.recvfrom(64) == (b"reverse", rx.getsockname()), "first reverse")
    elapsed = time.monotonic()-start
    check(elapsed < 8, elapsed)
    conn.sendall(b"B")
    check(client.recv(1) == b"B", "TCP reverse")
    client.sendall(b"C")
    check(conn.recv(1) == b"C", "TCP forward")
    for i in range(33):
        exchange(bytes([i]))
    check(not select.select([rx, tx], [], [], .2)[0], "late duplicate")
    for ctrl in controls:
        ctrl.sendall(b"E")
        check(ctrl.recv(1) == b"X", "accounting")
    print(f"PASS shared sockets TCP+UDP fenced=1 roundtrips=33 reverse_ms={elapsed*1000:.3f}")


check(os.getpid() != 1 and os.environ.get("ARCA_PRIVATE_PID") == "1", "isolated lab only")
subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
subprocess.run(["ip", "link", "add", "lab0", "type", "dummy"], check=True)
subprocess.run(["ip", "addr", "add", "198.18.0.1/32", "dev", "lab0"], check=True)
subprocess.run(["ip", "link", "set", "lab0", "up"], check=True)
if sys.argv[1] == "hub":
    hub()
else:
    node(sys.argv[1])
