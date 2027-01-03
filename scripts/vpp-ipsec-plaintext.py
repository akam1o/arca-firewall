"""Send the payload of an IPsec tunnel that has no SA through the isolated VPP.

A tunnel without an SA is a plain IP-in-IP tunnel. Without IPSEC_LOCAL (the
control) VPP sends the payload to the peer in the clear and decapsulates what
arrives from the peer address. With IPSEC_LOCAL neither may happen, and every
such packet is counted as a drop.
"""
import ctypes
import os
import select
import socket
import struct
import subprocess
import time

if os.getenv("ARCA_PRIVATE_PID") != "1" or os.getppid() != 1:
    raise SystemExit("requires private traffic harness")

DIR = "/run/arca-traffic"
PORT = 41000
FAMILIES = (
    # name, address family, outer protocol, VPP end, peer end, trust host, remote host, remote prefix
    ("ipv4", socket.AF_INET, 4, "192.0.2.1", "192.0.2.2", "192.0.1.2", "198.51.100.5", "198.51.100.0/24"),
    ("ipv6", socket.AF_INET6, 41, "2001:db8:2::1", "2001:db8:2::2", "2001:db8:1::2", "2001:db8:64::5", "2001:db8:64::/64"),
)


def ctl(*args):
    out = subprocess.check_output(["vppctl", "-s", DIR + "/cli.sock", *args], text=True)
    if "unknown input" in out:
        raise RuntimeError(out)
    return out


def enter(path):
    with open(path, "rb") as ns:
        if ctypes.CDLL(None, use_errno=True).setns(ns.fileno(), 0):
            raise OSError(ctypes.get_errno(), "setns")


def csum(data):
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def inner(family, src, dst, sport, payload):
    """A UDP datagram from the remote network to the trust host."""
    a, b = socket.inet_pton(family, src), socket.inet_pton(family, dst)
    length = 8 + len(payload)
    udp = struct.pack("!HHHH", sport, PORT, length, 0) + payload
    if family == socket.AF_INET:
        pseudo = a + b + struct.pack("!BBH", 0, 17, length)
    else:
        pseudo = a + b + struct.pack("!IHBB", length, 0, 0, 17)
    udp = udp[:6] + struct.pack("!H", csum(pseudo + udp) or 0xFFFF) + udp[8:]
    if family == socket.AF_INET6:
        return struct.pack("!IHBB", 6 << 28, length, 17, 64) + a + b + udp
    head = struct.pack("!BBHHHBBH", 0x45, 0, 20 + length, 0, 0, 64, 17, 0) + a + b
    return head[:10] + struct.pack("!H", csum(head)) + head[12:] + udp


def drain(sock, seconds):
    """Everything that arrives on sock within the window."""
    got, end = [], time.monotonic() + seconds
    while (left := end - time.monotonic()) > 0:
        if select.select([sock], [], [], left)[0]:
            got.append(sock.recvfrom(4096))
    return got


def drops():
    line = next(l for l in ctl("arca-fw", "show", "rules").splitlines() if l.startswith("STATS "))
    return int(line.split()[1])


def load(guarded):
    lines = ["IFACE host-edge1 trust", "IFACE host-edge2 untrust"]
    for (_, _, _, local, peer, *_), tunnel in zip(FAMILIES, tunnels):
        lines.append(f"IFACE {tunnel} vpn")
        if guarded:
            lines.append(f"IPSEC_LOCAL {local} {peer}")
    lines += [f"RULE trust vpn trust|vpn|out permit udp {PORT} any any",
              f"RULE vpn trust vpn|trust|in permit udp {PORT} any any",
              # The permit-all policy towards the peer network that lets the outer packet out.
              "RULE trust untrust trust|untrust|all permit any 0 any any"]
    with open(DIR + "/fw.conf", "w") as f:
        f.write("\n".join(lines) + "\n")
    out = ctl("arca-fw", "load", DIR + "/fw.conf")
    if not out.startswith("OK"):
        raise RuntimeError(out)


tunnels = []
for name, family, proto, local, peer, host, remote, prefix in FAMILIES:
    tunnel = ctl("create", "ipip", "tunnel", "src", local, "dst", peer).strip()
    tunnels.append(tunnel)
    if family == socket.AF_INET:
        ctl("set", "interface", "unnumbered", tunnel, "use", "host-edge2")
    else:
        ctl("enable", "ip6", "interface", tunnel)
    ctl("set", "interface", "state", tunnel, "up")
    ctl("ip", "route", "add", prefix, "via", tunnel)

sockets = {}
enter("/run/netns/peer1")
for name, family, proto, local, peer, host, remote, prefix in FAMILIES:
    sockets[name, "host"] = s = socket.socket(family, socket.SOCK_DGRAM)
    s.bind((host, PORT))
enter("/run/netns/peer2")
for name, family, proto, local, peer, host, remote, prefix in FAMILIES:
    sockets[name, "peer"] = s = socket.socket(family, socket.SOCK_RAW, proto)
    s.bind((peer, 0))
wire = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
wire.bind(("eth0", 0))
enter("/proc/1/ns/net")

sport = PORT
for phase in ("control", "guarded"):
    load(phase == "guarded")
    for name, family, proto, local, peer, host, remote, prefix in FAMILIES:
        want = int(phase == "control")
        before = drops()
        sport += 1
        mark = f"arca-ipsec-plaintext-{phase}-{name}".encode()
        drain(wire, 0.2)
        sockets[name, "host"].sendto(mark + b"-out", (remote, PORT))
        sockets[name, "peer"].sendto(inner(family, remote, host, sport, mark + b"-in"), (local, 0))
        # Frames that reach the peer with the payload, whatever the encapsulation.
        leaked = sum(1 for frame, addr in drain(wire, 1) if addr[2] != socket.PACKET_OUTGOING and mark + b"-out" in frame)
        injected = sum(1 for data, addr in drain(sockets[name, "host"], 0.2) if data == mark + b"-in" and addr[:2] == (remote, sport))
        dropped = drops() - before
        if (leaked, injected) != (want, want) or (phase == "guarded" and dropped != 2):
            print(ctl("show", "errors"), ctl("arca-fw", "show", "rules"))
            raise RuntimeError(f"{phase} {name}: leaked={leaked} injected={injected} drops={dropped}")
        print(f"IPSEC_PLAIN {phase} {name} sent=1 leaked={leaked} injected={injected}"
              + (f" drops={dropped}" if phase == "guarded" else ""), flush=True)
