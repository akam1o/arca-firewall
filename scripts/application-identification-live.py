"""Exercise application identification with the real plugin, daemon and packets.

Runs only inside vpp-api-traffic.sh's private namespaces (VPP_TEST_APPID=1).
Nothing is simulated. Each step prints what it sent, what arrived and the
counters that moved, and stops at the first mismatch.

Part A loads hand-written directives into the plugin and sends frames built
by hand between addresses that no host owns. Nothing answers or retransmits
them, so every frame is counted: sent, delivered and dropped. With
VPP_TEST_BRIDGE=1 the same frames cross a bridge domain.

Part B configures unified policies through the daemon's CLI and runs clients
and servers on the TCP stacks of the peers: Python's HTTP client and server,
with and without TLS, sshd and ssh-keyscan, and the C library's resolver. The
name server, the NTP exchange and the service without a signature are written
here. The kernels retransmit what the firewall drops, so Part B checks what
was delivered and which policy decided, and leaves the number of dropped
packets to Part A. It runs routed only.

With VPP_TEST_PAIR=1 the script runs Part H instead: the sessions of one plugin
process are handed to a second one, as on an HA pair, and with VPP_TEST_WITNESS
and VPP_TEST_HA the HA managers do it.

The argument is the test binary of internal/dataplane, which reads sessions
and sends session deltas through the Binary API socket. Part B also takes the
daemon from VPP_TEST_FIREWALLD and its CLI client from VPP_TEST_ARCAFWCTL.
"""
import ctypes
import http.client
import http.server
import json
import os
from pathlib import Path
import re
import secrets
import select
import shutil
import socket
import socketserver
import ssl
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

if os.environ.get("ARCA_PRIVATE_PID") != "1" or os.getppid() != 1:
    sys.exit("requires isolated VPP lab")
ROOT = Path("/run/arca-traffic")
NODES = {"a": ROOT, "b": ROOT / "b"}
TEST_BINARY = sys.argv[1]
# Part B: the daemon and its CLI client, as they are installed.
FIREWALLD = os.environ.get("VPP_TEST_FIREWALLD")
ARCAFWCTL = os.environ.get("VPP_TEST_ARCAFWCTL")
WORKERS = os.environ.get("VPP_TEST_WORKERS", "0")
BRIDGE = os.environ.get("VPP_TEST_BRIDGE") == "1"
PAIR = os.environ.get("VPP_TEST_PAIR") == "1"
WINDOW = 0.4
# One frame at a time: the order in which they reach the firewall is the
# order in which they were sent, whichever worker reads the interface.
GAP = 0.03
LIBC = ctypes.CDLL(None, use_errno=True)
HOME = os.open("/proc/self/ns/net", os.O_RDONLY)
ETH = {"peer1": bytes.fromhex("020000000102"), "peer2": bytes.fromhex("020000000202")}
GATEWAY = {"peer1": bytes.fromhex("020000000101"), "peer2": bytes.fromhex("020000000201")}
OTHER = {"peer1": "peer2", "peer2": "peer1"}
# Part A: a client behind peer1 and a server behind peer2 that do not exist.
HOSTS = {4: ("192.0.1.9", "192.0.2.9"), 6: ("2001:db8:1::9", "2001:db8:2::9")}
FIN, SYN, RST, PSH, ACK = 0x01, 0x02, 0x04, 0x08, 0x10
NEXT = {"tag": 0, "port": 20000}
TOTAL = {"sent": 0, "delivered": 0, "dropped": 0}
WIRES = {}

HTTP = b"GET /index.html HTTP/1.1\r\nHost: www.example.com\r\n\r\n"
# A TLS record that carries a ClientHello: record header, handshake header, version.
TLS = bytes.fromhex("1603010031" "0100002d" "0303") + bytes(43)
SSH = b"SSH-2.0-OpenSSH_9.2p1 Debian-2\r\n"
DNS = bytes.fromhex("1234" "0100" "0001" "0000" "0000" "0000") + b"\x07example\x03com\x00" + bytes.fromhex("00010001")
DNS_TCP = struct.pack("!H", len(DNS)) + DNS
NTP = b"\x23" + bytes(47)
QUIC = bytes.fromhex("c000000001") + bytes(1195)
OTHER_TCP = b"\x00\x01\x02 no protocol that the firewall knows"


def fail(*what):
    raise RuntimeError(what)


def say(text):
    print(text, flush=True)


def in_namespace(name, make):
    """What make() returns when it runs in a peer namespace; its sockets stay there."""
    with open("/run/netns/" + name, "rb", buffering=0) as ns:
        if LIBC.setns(ns.fileno(), 0):
            raise OSError(ctypes.get_errno(), "setns")
    try:
        return make()
    finally:
        if LIBC.setns(HOME, 0):
            raise OSError(ctypes.get_errno(), "setns")


def sh(*args):
    subprocess.run(args, check=True)


def ctl(*args, node="a"):
    return subprocess.check_output(["vppctl", "-s", NODES[node] / "cli.sock", *args], text=True, timeout=10)


def vpp(*args, node="a"):
    """A VPP command that prints nothing when it succeeds."""
    out = ctl(*args, node=node).strip()
    if out:
        fail("vppctl", args, out)


def apply(*args, node="a"):
    out = ctl("arca-fw", *args, node=node).strip()
    if out != "OK":
        fail("arca-fw", node, args, out)


def want(text, *needles):
    for needle in needles:
        if needle not in text:
            fail("missing", needle, text)
    return text


def unwanted(text, *needles):
    for needle in needles:
        if needle in text:
            fail("unexpected", needle, text)
    return text


def until(check, what, seconds=8):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if check():
            return
        time.sleep(.05)
    fail("timed out waiting for", what)


def rows(kind, what="rules", node="a"):
    return [line.split() for line in ctl("arca-fw", "show", what, node=node).splitlines()
            if line.startswith(kind + " ")]


def counters(node="a"):
    """Everything the plugin counts for application identification, by name."""
    out = {}
    for f in (line.split() for line in ctl("arca-fw", "show", "appid", node=node).splitlines()):
        if f[:1] == ["APP"] and len(f) == 3:
            out[f[1]] = int(f[2])
        elif f[:1] == ["APPID"] and len(f) == 6:
            out.update(zip(("pending", "denied", "nosyn", "ooo", "frag"), (int(v) for v in f[1:])))
    if "pending" not in out or len(out) != 12:
        fail("arca-fw show appid", out)
    for f in rows("RULE", node=node):
        name = "hit:" + f[1].split("|")[-1]
        out[name] = out.get(name, 0) + int(f[2])
    stats = rows("STATS", node=node)[0]
    out["default"], out["sessions"] = int(stats[1]), int(stats[4])
    return out


def changed(step, before, expected, noisy=(), node="a"):
    """Check which counters moved since before, and by how much. Returns the new counters.

    The counters in noisy depend on what a kernel retransmits and on when it
    closes a connection: one that expected names moved at least that far, and
    the others are not compared."""
    after = counters(node)
    got = {k: after.get(k, 0) - before.get(k, 0) for k in sorted(set(after) | set(before))
           if after.get(k, 0) != before.get(k, 0)}
    exact = {k: v for k, v in got.items() if k not in noisy}
    say("%s: counters %s" % (step, " ".join("%s=%+d" % kv for kv in exact.items()) or "unchanged"))
    if (exact != {k: v for k, v in expected.items() if v and k not in noisy}
            or any(got.get(k, 0) < expected[k] for k in noisy if k in expected)):
        say(ctl("arca-fw", "show", "appid", node=node) + ctl("arca-fw", "show", "sessions", node=node))
        fail(step, "unexpected counters", got, expected)
    return after


def applications(node="a"):
    """Source port of each session -> its application: pending while it is identified, - without one."""
    return {int(r[3]): r[14] if len(r) > 14 else "-" for r in rows("SESSION", "sessions", node=node)}


def expect_application(step, port, application, node="a"):
    got = applications(node).get(port)
    say("%s: session of source port %d application=%s expected=%s" % (step, port, got, application))
    if got != application:
        fail(step, "unexpected application", got, application)


def load(rules, update=False, node="a"):
    """Give the plugin a configuration: replace everything, or update as a commit does."""
    if BRIDGE:
        # What the daemon rendered for the bridge domain, with other rules.
        base = "".join(line + "\n" for line in (ROOT / "fw.conf").read_text().splitlines()
                       if not line.startswith("RULE "))
    else:
        base = "FLOW 1000 3600 30 300 30\nIFACE host-edge1 trust\nIFACE host-edge2 untrust\n"
    path = ROOT / "appid.conf"
    path.write_text(base + "".join("RULE trust untrust trust|untrust|%s\n" % r for r in rules))
    apply("update" if update else "load", path, node=node)


def clear(step, node="a"):
    """Remove every session; nothing may be left in the table or counted as being identified."""
    apply("clear", "sessions", node=node)
    now = counters(node)
    if now["sessions"] or now["pending"] or applications(node):
        fail(step, "sessions left after clear", now)


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    return ~total & 0xffff


class Packet:
    def __init__(self, side, key, frame):
        self.side, self.key, self.frame = side, key, frame


class Flow:
    """One TCP or UDP 5-tuple between the two hosts of Part A. The client is behind peer1."""

    def __init__(self, family=4, dport=80, proto=6):
        NEXT["port"] += 1
        self.family, self.proto, self.sport, self.dport = family, proto, NEXT["port"], dport
        self.isn = [1000, 5000]
        self.next = [1001, 5001]

    def packet(self, direction, segment, at, fragment):
        """An Ethernet frame of one direction; at: where the checksum goes in the segment."""
        side = ("peer1", "peer2")[direction]
        kind = socket.AF_INET if self.family == 4 else socket.AF_INET6
        hosts = HOSTS[self.family] if direction == 0 else HOSTS[self.family][::-1]
        src, dst = (socket.inet_pton(kind, host) for host in hosts)
        if self.family == 4:
            pseudo = src + dst + struct.pack("!BBH", 0, self.proto, len(segment))
        else:
            pseudo = src + dst + struct.pack("!I3xB", len(segment), self.proto)
        segment = segment[:at] + struct.pack("!H", checksum(pseudo + segment)) + segment[at + 2:]
        NEXT["tag"] += 1
        tag = NEXT["tag"]
        # Routed: to the firewall. Bridged: straight to the peer on the other side.
        eth = (ETH[OTHER[side]] if BRIDGE else GATEWAY[side]) + ETH[side]
        if self.family == 4:
            # Every frame has an IPv4 identification of its own, which the firewall keeps.
            head = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(segment), tag, 0x2000 if fragment else 0,
                               64, self.proto, 0, src, dst)
            head = head[:10] + struct.pack("!H", checksum(head)) + head[12:]
            return Packet(side, (src, tag), eth + b"\x08\x00" + head + segment)
        proto = self.proto
        if fragment:
            # The first fragment of more: offset 0, M set.
            segment = struct.pack("!BBHI", proto, 0, 1, tag) + segment
            proto = 44
        head = struct.pack("!IHBB", 0x60000000 | tag, len(segment), proto, 64) + src + dst
        return Packet(side, (src, tag), eth + b"\x86\xdd" + head + segment)

    def tcp(self, direction, flags, data=b"", at=None, isn=None, fragment=False):
        """A segment. at: the offset of data in the stream instead of what follows the last segment."""
        ports = (self.sport, self.dport) if direction == 0 else (self.dport, self.sport)
        if flags & SYN:
            if isn is not None:
                self.isn[direction], self.next[direction] = isn, isn + 1
            seq = self.isn[direction]
        elif at is not None:
            seq = self.isn[direction] + 1 + at
        else:
            seq = self.next[direction]
            self.next[direction] += len(data) + bool(flags & FIN)
        ack = self.next[1 - direction] if flags & ACK else 0
        segment = struct.pack("!HHIIBBHHH", *ports, seq, ack, 0x50, flags, 65535, 0, 0) + data
        return self.packet(direction, segment, 16, fragment)

    def udp(self, direction, data, fragment=False):
        ports = (self.sport, self.dport) if direction == 0 else (self.dport, self.sport)
        return self.packet(direction, struct.pack("!HHHH", *ports, 8 + len(data), 0) + data, 6, fragment)

    def syn(self, **options):
        return self.tcp(0, SYN, **options)

    def ack(self, direction=0):
        return self.tcp(direction, ACK)

    def data(self, data, direction=0, **options):
        return self.tcp(direction, PSH | ACK, data, **options)

    def open(self):
        return [self.syn(), self.tcp(1, SYN | ACK), self.ack()]


def wire(namespace):
    """Every frame on the link of a peer, whatever its addresses are."""
    if namespace not in WIRES:
        sock = in_namespace(namespace, lambda: socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)))
        sock.bind(("eth0", 0))
        WIRES[namespace] = sock
    return WIRES[namespace]


def received(namespace):
    """The frames that the firewall sent to a peer since the last call."""
    sock, got = wire(namespace), []
    while select.select([sock], [], [], 0)[0]:
        frame, meta = sock.recvfrom(65535)
        if meta[2] != socket.PACKET_OUTGOING:
            got.append(frame)
    return got


def key_of(frame):
    """Source address and the number that Flow.packet gave a frame."""
    if frame[12:14] == b"\x08\x00" and len(frame) >= 34:
        return frame[26:30], int.from_bytes(frame[18:20], "big")
    if frame[12:14] == b"\x86\xdd" and len(frame) >= 54:
        return frame[22:38], int.from_bytes(frame[14:18], "big") & 0xfffff
    return None


def run(step, packets, dropped=()):
    """Send frames in order. Each reaches the other side exactly once, except those at the indices in dropped."""
    for namespace in ETH:
        received(namespace)
    for packet in packets:
        if wire(packet.side).send(packet.frame) != len(packet.frame):
            fail(step, "short send")
        time.sleep(GAP)
    time.sleep(WINDOW)
    got = {}
    for namespace in ETH:
        for frame in received(namespace):
            key = (namespace, key_of(frame))
            got[key] = got.get(key, 0) + 1
    counts = [got.pop((OTHER[p.side], p.key), 0) for p in packets]
    # What is left came back to its sender or was never sent.
    ours = {socket.inet_pton(socket.AF_INET if f == 4 else socket.AF_INET6, h) for f in HOSTS for h in HOSTS[f]}
    stray = {key: n for key, n in got.items() if key[1] and key[1][0] in ours}
    delivered = [i for i, n in enumerate(counts) if n]
    expected = [i for i in range(len(packets)) if i not in dropped]
    say("%s: sent=%d delivered=%d dropped=%d expected delivered=%d dropped=%d"
        % (step, len(packets), len(delivered), len(packets) - len(delivered), len(expected), len(packets) - len(expected)))
    if delivered != expected or stray or any(n > 1 for n in counts):
        say(ctl("arca-fw", "show", "appid") + ctl("arca-fw", "show", "sessions") + ctl("arca-fw", "show", "rules"))
        fail(step, "unexpected delivery", counts, expected, stray)
    TOTAL["sent"] += len(packets)
    TOTAL["delivered"] += len(delivered)
    TOTAL["dropped"] += len(packets) - len(delivered)


MAIN = [
    "web permit any 0 any any junos:HTTP,junos:SSL",
    "shell permit tcp 2222 any any junos:SSH",
    "nossh deny any 0 any any junos:SSH",
    "names permit any 0 any any junos:DNS,junos:NTP",
    "quic permit udp 443 any any junos:QUIC",
    "legacy permit udp 41000 any any",
]
ORDER = [
    "nohttp deny tcp 8080 any any junos:HTTP",
    "nossl deny tcp 8080 any any junos:SSL",
    "open permit tcp 9090 any any",
    "late deny tcp 9090 any any junos:HTTP",
]


def plugin_family(family):
    ip = "ipv%d" % family
    load(MAIN)
    before = counters()

    # A1. Each signature, and the policy that the application selects.
    for label, port, speaker, payload, application, rule in (
            ("HTTP", 80, 0, HTTP, "junos:HTTP", "web"),
            ("TLS", 443, 0, TLS, "junos:SSL", "web"),
            ("TLS on another port", 8443, 0, TLS, "junos:SSL", "web"),
            ("SSH, the client speaks first", 2222, 0, SSH, "junos:SSH", "shell"),
            ("SSH, the server speaks first", 2222, 1, SSH, "junos:SSH", "shell"),
            ("DNS over TCP", 53, 0, DNS_TCP, "junos:DNS", "names")):
        step = "A1 %s %s" % (ip, label)
        flow = Flow(family, port)
        run(step + " handshake", flow.open())
        before = changed(step + " handshake", before, {"pending": 1, "sessions": 1})
        expect_application(step + " handshake", flow.sport, "pending")
        run(step, [flow.data(payload, speaker), flow.ack(1 - speaker), flow.data(b"answer", 1 - speaker), flow.ack(speaker)])
        before = changed(step, before, {"pending": -1, application: 1, "hit:" + rule: 1})
        expect_application(step, flow.sport, application)
    for label, port, payload, counted in (
            ("SSH where a policy denies it", 22, SSH, {"hit:nossh": 1}),
            ("a protocol without a signature and without a policy", 7000, OTHER_TCP, {"default": 1})):
        step = "A1 %s %s" % (ip, label)
        flow = Flow(family, port)
        run(step + " handshake", flow.open())
        before = changed(step + " handshake", before, {"pending": 1, "sessions": 1})
        # The data that identifies the flow, the same data again, and the server.
        run(step, [flow.data(payload), flow.data(payload, at=0), flow.ack(1)], dropped=[0, 1, 2])
        counted = dict(counted, pending=-1, sessions=-1, denied=1, nosyn=1, default=counted.get("default", 0) + 1)
        before = changed(step, before, counted)
    say("PASS A1 %s: HTTP, TLS, SSH from either side and DNS over TCP identified and permitted by the policy of "
        "the application; denied SSH and an unknown protocol closed at the packet that identified them" % ip)

    # A2. Data counts only where its sequence number places it.
    flow = Flow(family, 80)
    run("A2 %s request in pieces" % ip, flow.open() + [flow.data(b"G"), flow.data(b"ET"), flow.data(b"G", at=0)])
    before = changed("A2 %s request in pieces" % ip, before, {"pending": 1, "sessions": 1})
    run("A2 %s the rest of the request" % ip, [flow.data(b" /a HTTP/1.1\r\n\r\n"), flow.data(b"ok", 1)])
    before = changed("A2 %s the rest of the request" % ip, before, {"pending": -1, "junos:HTTP": 1, "hit:web": 1})
    flow = Flow(family, 80)
    run("A2 %s a second copy that differs" % ip,
        flow.open() + [flow.data(b"GE"), flow.data(b"SS", at=0), flow.data(b"GET /", at=0), flow.data(b"ok", 1)], dropped=[4])
    before = changed("A2 %s a second copy that differs" % ip, before, {"sessions": 1, "ooo": 1, "junos:HTTP": 1, "hit:web": 1})
    expect_application("A2 %s a second copy that differs" % ip, flow.sport, "junos:HTTP")
    flow = Flow(family, 443)
    run("A2 %s data beyond a hole" % ip,
        flow.open() + [flow.data(TLS[5:], at=5), flow.data(TLS[:5]), flow.data(TLS[5:])], dropped=[3])
    before = changed("A2 %s data beyond a hole" % ip, before, {"sessions": 1, "ooo": 1, "junos:SSL": 1, "hit:web": 1})
    flow = Flow(family, 80)
    run("A2 %s another SYN after data" % ip,
        flow.open() + [flow.data(b"GE"), flow.syn(isn=9000)], dropped=[4])
    before = changed("A2 %s another SYN after data" % ip, before, {"sessions": 1, "pending": 1, "ooo": 1})
    flow = Flow(family, 80)
    run("A2 %s another SYN before data" % ip,
        [flow.syn(), flow.syn(), flow.syn(isn=7000), flow.tcp(1, SYN | ACK), flow.ack(), flow.data(HTTP)])
    before = changed("A2 %s another SYN before data" % ip, before, {"sessions": 1, "junos:HTTP": 1, "hit:web": 1})
    flow = Flow(family, 80)
    run("A2 %s reset before identification" % ip, flow.open() + [flow.data(b"GE"), flow.tcp(0, RST)])
    before = changed("A2 %s reset before identification" % ip, before, {})
    say("PASS A2 %s: a request in pieces and a repeated piece passed; a differing copy, data beyond a hole and a "
        "second SYN after data were dropped and did not change what was identified" % ip)

    # A3. A flow that is not seen from its SYN cannot be identified.
    flow = Flow(family, 80)
    run("A3 %s without a SYN" % ip,
        [flow.ack(), flow.data(HTTP), flow.tcp(0, SYN | ACK), flow.tcp(0, FIN | ACK)], dropped=[0, 1, 2, 3])
    before = changed("A3 %s without a SYN" % ip, before, {"nosyn": 4})
    say("PASS A3 %s: 4 segments without a session and without a plain SYN sent, 0 delivered, 4 counted" % ip)

    # A4. Fragments are dropped until the application is known.
    flow = Flow(family, 80)
    run("A4 %s fragment of a SYN" % ip, [flow.syn(fragment=True)], dropped=[0])
    run("A4 %s fragment of the request" % ip, flow.open() + [flow.data(HTTP, at=0, fragment=True), flow.data(HTTP)], dropped=[3])
    run("A4 %s fragment of a datagram" % ip, [Flow(family, 53, 17).udp(0, DNS, fragment=True)], dropped=[0])
    before = changed("A4 %s" % ip, before, {"frag": 3, "sessions": 1, "junos:HTTP": 1, "hit:web": 1})
    say("PASS A4 %s: 3 fragments sent before identification, 0 delivered, 3 counted; the whole request was identified" % ip)

    # A5. UDP is decided by its first datagram.
    for label, port, payload, application, rule in (
            ("DNS", 53, DNS, "junos:DNS", "names"),
            ("NTP", 123, NTP, "junos:NTP", "names"),
            ("NTP on another port", 1123, NTP, "junos:NTP", "names"),
            ("QUIC", 443, QUIC, "junos:QUIC", "quic"),
            ("no signature, a rule without an application", 41000, b"hello", "junos:UNKNOWN", "legacy")):
        step = "A5 %s %s" % (ip, label)
        flow = Flow(family, port, 17)
        run(step, [flow.udp(0, payload), flow.udp(1, b"answer"), flow.udp(0, payload)])
        before = changed(step, before, {"sessions": 1, application: 1, "hit:" + rule: 1})
        expect_application(step, flow.sport, application)
    run("A5 %s QUIC outside the port of its policy" % ip, [Flow(family, 8443, 17).udp(0, QUIC)], dropped=[0])
    run("A5 %s no signature and no policy" % ip, [Flow(family, 9999, 17).udp(0, b"hello")], dropped=[0])
    before = changed("A5 %s without a policy" % ip, before, {"default": 2})
    say("PASS A5 %s: DNS, NTP and QUIC identified from the first datagram, which was delivered; "
        "2 datagrams without a policy for their application dropped and counted" % ip)
    clear("A5 " + ip)

    # A6. Candidates that all deny drop the SYN; a rule without an
    # application that comes first decides as before.
    load(ORDER)
    before = counters()
    run("A6 %s every candidate denies" % ip, [Flow(family, 8080).syn()], dropped=[0])
    before = changed("A6 %s every candidate denies" % ip, before, {"hit:nohttp": 1})
    flow = Flow(family, 9090)
    run("A6 %s a rule without an application first" % ip, flow.open() + [flow.data(HTTP), flow.data(b"ok", 1)])
    before = changed("A6 %s a rule without an application first" % ip, before, {"sessions": 1, "hit:open": 1})
    expect_application("A6 " + ip, flow.sport, "-")
    say("PASS A6 %s: a SYN whose candidates all deny was dropped at once; a rule without an application ahead "
        "of them permitted HTTP without identifying it" % ip)
    clear("A6 " + ip)

    # A7. A configuration change while a flow is being identified.
    load(MAIN)
    before = counters()
    known, first, second = Flow(family, 80), Flow(family, 80), Flow(family, 80)
    run("A7 %s before the change" % ip, known.open() + [known.data(HTTP)] + first.open() + second.open())
    before = changed("A7 %s before the change" % ip, before, {"sessions": 3, "pending": 2, "junos:HTTP": 1, "hit:web": 1})
    load(["block deny any 0 any any junos:HTTP"] + MAIN, update=True)
    now = counters()
    if (now["sessions"], now["pending"]) != (3, 2):
        fail("A7 a rule inserted above removed sessions", now)
    run("A7 %s a deny inserted above" % ip, [known.data(b"more"), first.data(HTTP)], dropped=[1])
    before = changed("A7 %s a deny inserted above" % ip, now, {"sessions": -1, "pending": -1, "denied": 1, "hit:block": 1})
    load(MAIN[1:], update=True)
    now = counters()
    if now["sessions"] or now["pending"]:
        fail("A7 sessions of a removed rule are left", now)
    run("A7 %s the rule removed" % ip, [known.data(b"more"), second.data(HTTP)], dropped=[0, 1])
    changed("A7 %s the rule removed" % ip, now, {"nosyn": 2})
    say("PASS A7 %s: a flow identified after a deny was inserted above took the deny, an identified session kept "
        "its policy, and removing the policy released both kinds of session" % ip)
    clear("A7 " + ip)


def binary_api(step, expected, node="a"):
    """Read the sessions through the Binary API socket with the generated bindings."""
    env = dict(os.environ, ARCA_TEST_ISOLATED_APPID_DIR=str(NODES[node]), ARCA_TEST_APPID_EXPECT=expected)
    out = subprocess.run([TEST_BINARY, "-test.v", "-test.timeout=20s", "-test.run=^TestVPPApplicationLive$"],
                         env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT).stdout
    line = "binary API applications: sessions=%d %s" % (sum(int(p.split("=")[1]) for p in expected.split()), expected)
    if "--- PASS: TestVPPApplicationLive " not in out or line not in out:
        fail(step, "binary API", line, out)
    say("%s %s" % (step, line))


def plugin():
    """Part A: the data plane by itself."""
    if not BRIDGE:
        for side in (1, 2):
            for host in (HOSTS[4][side - 1], HOSTS[6][side - 1]):
                vpp("set", "ip", "neighbor", "host-edge%d" % side, host, "02:00:00:00:0%d:02" % side, "static")
    say("workers=%s %s" % (WORKERS, " | ".join(" ".join(line.split()) for line in
                                               ctl("show", "interface", "rx-placement").splitlines() if line.strip())))
    say(ctl("arca-fw", "show", "datapath").split(" packets=")[0])
    for family in (4, 6):
        plugin_family(family)

    # A8. The Binary API reports the application of each session as the CLI does.
    load(["plain permit tcp 9090 any any"] + MAIN)
    known, pending, plain = Flow(4, 80), Flow(6, 443), Flow(4, 9090)
    run("A8 sessions of every kind", known.open() + [known.data(HTTP)] + pending.open() + plain.open() +
        [Flow(6, 53, 17).udp(0, DNS), Flow(4, 41000, 17).udp(0, b"hello")])
    binary_api("A8", "identifying=1 junos:DNS=1 junos:HTTP=1 junos:UNKNOWN=1 none=1")
    events = [r[-1] for r in rows("EVENT", "events") if len(r) == 16]
    say("A8 events with an application: %s" % " ".join(sorted(set(events))))
    if not {"junos:HTTP", "junos:DNS", "junos:UNKNOWN"} <= set(events):
        fail("A8 events", events)
    clear("A8")
    say("PASS A8: the Binary API and the CLI report the same 5 sessions: one being identified, "
        "junos:HTTP, junos:DNS, junos:UNKNOWN and one without an application")
    say("PASS A: %s sent=%d delivered=%d dropped=%d workers=%s"
        % ("bridged" if BRIDGE else "routed", TOTAL["sent"], TOTAL["delivered"], TOTAL["dropped"], WORKERS))


# Part B: the peers themselves, which own these addresses.
PEERS = {4: ("192.0.1.2", "192.0.2.2"), 6: ("2001:db8:1::2", "2001:db8:2::2")}
POLICY = "set security policies from-zone trust to-zone untrust policy "
BASE = """set system host-name appid-live
set security zones security-zone trust interfaces host-edge1
set security zones security-zone untrust interfaces host-edge2
%(p)sweb match dynamic-application [ junos:HTTP junos:SSL ]
%(p)sweb then permit
%(p)snossh match application any
%(p)snossh match dynamic-application junos:SSH
%(p)snossh then deny
%(p)snames match dynamic-application [ junos:DNS junos:NTP ]
%(p)snames then permit""" % {"p": POLICY}
# How long a client waits for an answer, and how long a service keeps a
# connection that sends nothing.
WAIT = 2
IDLE = 120
REAL = {"sent": 0, "answered": 0, "refused": 0}
# What depends on how often a kernel repeats what the firewall dropped.
NOISY = ("nosyn", "default", "sessions", "hit:nossh", "hit:block")
NAME = "www.appid-live.test"
ANSWER = {4: "198.51.100.7", 6: "2001:db8:ffff::7"}
PAGE = b"arca /appid"
# (address, port) of a service of peer2 -> the exchanges it answered.
SERVED = {}
# (policy, source or None, destination, application) of every session that the
# daemon must have logged, and (source, destination) of those it must not have.
LOGGED = []
UNLOGGED = []
# The resolver's file and the host key of sshd, once Part B has made them.
LAB = {}


class CLI:
    """One connection to the daemon's CLI socket, as arcafwctl opens it."""

    def __init__(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(30)
        self.sock.connect(str(ROOT / "cli-api"))
        self.stream = self.sock.makefile("rwb", buffering=0)
        self.mode = "operational"

    def ask(self, line, content=""):
        req = dict(line=line, mode=self.mode, author="admin", content=content)
        self.stream.write(json.dumps(req).encode() + b"\n")
        reply = json.loads(self.stream.readline())
        first = line.split()[0]
        if reply["ok"]:
            if self.mode == "operational" and first == "configure":
                self.mode = "configure"
            elif self.mode == "configure" and (first == "exit" or line.startswith("commit and-quit")):
                self.mode = "operational"
        return reply

    def __call__(self, line, content=""):
        reply = self.ask(line, content)
        if not reply["ok"]:
            fail(line, reply["error"])
        return reply.get("output", "")

    def refused(self, line, *reasons):
        reply = self.ask(line)
        if reply["ok"] or not all(r in reply["error"] for r in reasons):
            fail("expected refusal", line, reasons, reply)
        return reply["error"]

    def close(self):
        self.stream.close()
        self.sock.close()


def family_of(host):
    return socket.AF_INET6 if ":" in host else socket.AF_INET


def served(address):
    SERVED[address[:2]] = SERVED.get(address[:2], 0) + 1


class Page(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = IDLE

    def do_GET(self):
        served(self.server.server_address)
        body = b"arca " + self.path.encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class Web(http.server.ThreadingHTTPServer):
    """An HTTP server on one address of peer2; with tls, behind TLS."""
    daemon_threads = True

    def __init__(self, host, port, tls=None):
        self.address_family, self.tls = family_of(host), tls
        super().__init__((host, port), Page)

    def server_bind(self):
        # HTTPServer looks its own name up here, and the resolver is part of the test.
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]

    def finish_request(self, request, client):
        request.settimeout(IDLE)
        if self.tls is None:
            return super().finish_request(request, client)
        with self.tls.wrap_socket(request, server_side=True) as secure:
            super().finish_request(secure, client)

    def handle_error(self, request, client):
        # A connection that the firewall closed; the client side checks it.
        pass


class Repeat(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(IDLE)
        try:
            while data := self.request.recv(4096):
                served(self.server.server_address)
                self.request.sendall(data)
        except OSError:
            pass


class Echo(socketserver.ThreadingTCPServer):
    """A service without a signature: it returns what it receives."""
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, host, port):
        self.address_family = family_of(host)
        super().__init__((host, port), Repeat)


def answer(request):
    """What the UDP services of peer2 answer: an SNTP server, and a name server that knows NAME."""
    if len(request) == 48 and request[0] & 7 == 3:
        return b"\x24\x01" + bytes(22) + request[40:48] + bytes(16)
    try:
        end = request.index(0, 12) + 5
        kind = struct.unpack("!H", request[end - 4:end - 2])[0]
    except (ValueError, struct.error):
        return None
    address = {1: socket.inet_pton(socket.AF_INET, ANSWER[4]), 28: socket.inet_pton(socket.AF_INET6, ANSWER[6])}.get(kind)
    reply = request[:2] + struct.pack("!HHHHH", 0x8180, 1, 1 if address else 0, 0, 0) + request[12:end]
    if address:
        reply += b"\xc0\x0c" + struct.pack("!HHIH", kind, 1, 60, len(address)) + address
    return reply


class Responder(threading.Thread):
    """A UDP service on one address of peer2 that counts the datagrams it received."""

    def __init__(self, host, port):
        super().__init__(daemon=True)
        self.address = (host, port)

        def make():
            sock = socket.socket(family_of(host), socket.SOCK_DGRAM)
            sock.bind((host, port))
            return sock
        self.sock = in_namespace("peer2", make)
        self.start()

    def run(self):
        while True:
            request, client = self.sock.recvfrom(2048)
            reply = answer(request)
            served(self.address)
            if reply:
                self.sock.sendto(reply, client)


def services():
    """Start what peer2 serves. Returns the TLS context of a client that trusts it, and sshd."""
    cert, key = ROOT / "tls.crt", ROOT / "tls.key"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                    "-days", "1", "-subj", "/CN=appid-live", "-keyout", key, "-out", cert, "-addext",
                    "subjectAltName=" + ",".join("IP:" + PEERS[f][1] for f in PEERS)],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert, key)
    trust = ssl.create_default_context(cafile=str(cert))
    # The certificate is its own issuer and has no key usage.
    trust.verify_flags &= ~ssl.VERIFY_X509_STRICT
    servers = []
    for family in PEERS:
        host = PEERS[family][1]
        for port in (80, 8080, 8081):
            servers.append(in_namespace("peer2", lambda: Web(host, port)))
        for port in (443, 3128):
            servers.append(in_namespace("peer2", lambda: Web(host, port, tls)))
        servers.append(in_namespace("peer2", lambda: Echo(host, 7000)))
        for port in (53, 5353, 123):
            Responder(host, port)
    for server in servers:
        threading.Thread(target=server.serve_forever, daemon=True).start()

    sh("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(ROOT / "ssh_host_ed25519_key"))
    os.makedirs("/run/sshd", exist_ok=True)
    conf = "Port 22\nPort 8000\nHostKey %s\nPidFile none\nLoginGraceTime 5\nUsePAM no\n" % (ROOT / "ssh_host_ed25519_key")
    (ROOT / "sshd.conf").write_text(conf + "PerSourcePenalties no\n")
    # OpenSSH before 9.8, as in Debian 12, has no penalties and refuses the option.
    if subprocess.run(["/usr/sbin/sshd", "-t", "-f", ROOT / "sshd.conf"], capture_output=True).returncode:
        (ROOT / "sshd.conf").write_text(conf)
    log = open(ROOT / "sshd.log", "w")
    sshd = subprocess.Popen(["ip", "netns", "exec", "peer2", "/usr/sbin/sshd", "-D", "-e", "-f", ROOT / "sshd.conf"],
                            stdout=log, stderr=log)
    try:
        until(lambda: (ROOT / "sshd.log").read_text().count("Server listening on") == 4, "sshd on 2 ports, IPv4 and IPv6")
    except RuntimeError:
        sshd.kill()
        say((ROOT / "sshd.log").read_text())
        raise
    say("B services in peer2: HTTP 80/8080/8081, TLS 443/3128, sshd 22/8000, echo 7000, DNS 53/5353, NTP 123; IPv4 and IPv6")
    return trust, sshd


def resolver():
    """Point the C library's resolver of this process at a file of the test. Returns the file."""
    path = ROOT / "resolv.conf"
    path.write_text("")
    target = Path(os.path.realpath("/etc/resolv.conf"))
    if target.exists():
        # The mount namespace is private: the system's file is untouched.
        sh("mount", "--bind", str(path), str(target))
        return path
    if Path("/run") not in target.parents:
        fail("cannot replace", target)
    target.parent.mkdir(parents=True, exist_ok=True)
    return target


class Client:
    """A TCP connection of peer1 to a service of peer2. sock is None when the SYN got no answer."""

    def __init__(self, family, port):
        self.host, self.port, self.conn, self.source = PEERS[family][1], port, None, None
        REAL["sent"] += 1
        try:
            self.sock = in_namespace("peer1", lambda: socket.create_connection((self.host, port), WAIT))
            self.source = self.sock.getsockname()[1]
        except TimeoutError:
            self.sock = None

    def get(self, path, tls=None):
        """The body that the service returns for a GET, or None when it returns nothing."""
        try:
            if self.conn is None and tls:
                self.sock = tls.wrap_socket(self.sock, server_hostname=self.host)
                self.conn = http.client.HTTPSConnection(self.host, self.port, context=tls)
            elif self.conn is None:
                self.conn = http.client.HTTPConnection(self.host, self.port)
            self.conn.sock = self.sock
            self.conn.request("GET", path)
            return self.conn.getresponse().read()
        except (OSError, http.client.HTTPException):
            return None

    def echo(self, data):
        try:
            self.sock.sendall(data)
            got = b""
            while len(got) < len(data) and (part := self.sock.recv(4096)):
                got += part
            return got
        except OSError:
            return None

    def close(self, reset=False):
        """reset: with a RST, so that the kernel does not repeat what the firewall dropped."""
        if self.sock is None:
            return
        try:
            if reset:
                self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            self.sock.close()
        except OSError:
            # A TLS handshake that failed has closed it.
            pass
        self.sock = None


def datagram(family, port, payload):
    """One datagram of peer1 to a service of peer2: (source port, the answer or None)."""
    host = PEERS[family][1]
    REAL["sent"] += 1
    with in_namespace("peer1", lambda: socket.socket(family_of(host), socket.SOCK_DGRAM)) as sock:
        sock.settimeout(WAIT)
        sock.connect((host, port))
        sock.send(payload)
        try:
            return sock.getsockname()[1], sock.recv(2048)
        except OSError:
            return sock.getsockname()[1], None


def resolve(family):
    """The address that the C library in peer1 gets for NAME from the name server of peer2."""
    kind = family_of(PEERS[family][1])
    LAB["resolv.conf"].write_text("nameserver %s\noptions timeout:1 attempts:1\n" % PEERS[family][1])
    REAL["sent"] += 1
    try:
        return in_namespace("peer1", lambda: socket.getaddrinfo(NAME, None, kind, socket.SOCK_DGRAM))[0][4][0]
    except socket.gaierror:
        return None


def keyscan(family, port):
    """The host key that sshd of peer2 gives ssh-keyscan in peer1."""
    REAL["sent"] += 1
    out = subprocess.run(["ip", "netns", "exec", "peer1", "ssh-keyscan", "-T", str(WAIT), "-t", "ed25519",
                          "-p", str(port), PEERS[family][1]],
                         stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=60).stdout
    keys = [f[2] for f in (line.split() for line in out.splitlines()) if len(f) == 3 and f[1] == "ssh-ed25519"]
    return keys[0] if keys else None


def ping(family):
    REAL["sent"] += 1
    return subprocess.run(["ip", "netns", "exec", "peer1", "ping", "-%d" % family, "-c", "1", "-W", "1", PEERS[family][1]],
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0


WHAT = {
    "http": "HTTP on port %d", "tls": "HTTP over TLS on port %d", "echo": "a service without a signature on port %d",
    "ssh": "ssh-keyscan of sshd on port %d", "resolver": "the C library's resolver, name server on port %d",
    "dns": "a DNS query to port %d", "ntp": "SNTP on port %d", "ping": "ping",
}


def attempt(trust, family, kind, port):
    """One exchange of peer1 with a service of peer2: (whether it was answered, source port, connection)."""
    if kind == "resolver":
        return resolve(family) == ANSWER[family], None, None
    if kind == "ssh":
        return keyscan(family, port) == LAB["host key"], None, None
    if kind == "ping":
        return ping(family), None, None
    if kind == "ntp":
        stamp = secrets.token_bytes(8)
        source, reply = datagram(family, port, b"\x23" + bytes(39) + stamp)
        return bool(reply) and len(reply) == 48 and reply[0] & 7 == 4 and reply[24:32] == stamp, source, None
    if kind == "dns":
        query = secrets.token_bytes(2) + DNS[2:]
        source, reply = datagram(family, port, query)
        return bool(reply) and reply[:2] == query[:2] and reply.endswith(socket.inet_aton(ANSWER[4])), source, None
    client = Client(family, port)
    if client.sock is None:
        return False, None, client
    if kind == "echo":
        return client.echo(OTHER_TCP) == OTHER_TCP, client.source, client
    return client.get("/appid", trust if kind == "tls" else None) == PAGE, client.source, client


def session(op, step, source, policy, application, reason=""):
    """The row of show security flow session for a source port: its policy and application."""
    out = op("show security flow session source-port %d" % source)
    found = [line for line in out.splitlines() if line.split()[:1] and line.split()[0].endswith(":%d" % source)]
    if len(found) != 1 or "APPLICATION" not in out.splitlines()[0]:
        fail(step, "session of source port", source, out)
    f = found[0].split()
    say("%s: session %s -> %s policy=%s application=%s" % (step, f[0], f[1], f[5], f[6]))
    if f[5].split("/")[-1] != policy or f[6] != application or reason not in found[0]:
        fail(step, "unexpected session", found[0], policy, application, reason)


def permitted(op, trust, label, family, kind, port, policy, application, hold=False):
    """An exchange that is answered under a policy. Returns its connection when hold keeps it open."""
    step = "%s ipv%d %s" % (label, family, WHAT[kind] % port if "%" in WHAT[kind] else WHAT[kind])
    peer1, peer2 = PEERS[family]
    before, reached = counters(), SERVED.get((peer2, port), 0)
    answered, source, client = attempt(trust, family, kind, port)
    if not answered:
        say(ctl("arca-fw", "show", "appid") + ctl("arca-fw", "show", "rules"))
        fail(step, "not answered")
    REAL["answered"] += 1
    if source:
        session(op, step, source, policy, application)
    LOGGED.append((policy, "%s:%d" % (peer1, source) if source else None,
                   "%s:%d" % (peer2, port) if port else peer2, application))
    if client and not hold:
        client.close()
    say("%s: answered under policy %s as %s" % (step, policy, application))
    changed(step, before, {application: 1, "hit:" + policy: 1}, NOISY)
    if kind not in ("ssh", "ping") and SERVED.get((peer2, port), 0) != reached + 1:
        fail(step, "the service answered", SERVED.get((peer2, port), 0) - reached)
    return client


def refused(op, trust, label, family, kind, port, at, counted, loose=()):
    """An exchange that gets no answer. at: syn, when the connection does not open, or data, when it does."""
    step = "%s ipv%d %s" % (label, family, WHAT[kind] % port if "%" in WHAT[kind] else WHAT[kind])
    peer1, peer2 = PEERS[family]
    before, reached = counters(), SERVED.get((peer2, port), 0)
    answered, source, client = attempt(trust, family, kind, port)
    if answered:
        fail(step, "answered")
    if client and (client.sock is None) != (at == "syn"):
        fail(step, "not refused at the", at)
    REAL["refused"] += 1
    if source:
        unwanted(op("show security flow session source-port %d" % source), ":%d " % source)
        UNLOGGED.append(("%s:%d" % (peer1, source), "%s:%d" % (peer2, port)))
    if client:
        client.close(reset=True)
    say("%s: no answer%s" % (step, {"syn": ", the connection did not open", "data": " on an open connection"}.get(at, "")))
    changed(step, before, counted, NOISY + tuple(loose))
    if SERVED.get((peer2, port), 0) != reached:
        fail(step, "the service was reached")


def arcafwctl(*commands):
    """Commands typed into the CLI client, which expands what is relative to an edit level."""
    done = subprocess.run([ARCAFWCTL, "-socket", ROOT / "cli-api", "-user", "admin", "-c", "; ".join(commands)],
                          text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if done.returncode:
        fail("arcafwctl", commands, done.stdout)
    return done.stdout


def policies(op):
    """The statements of the running configuration under security policies, as set commands."""
    return [line for line in op("show configuration | display set").splitlines() if line.startswith(POLICY)]


def expect_policies(step, op, expected):
    got = policies(op)
    if got != [POLICY + line for line in expected]:
        fail(step, "running policies", got)
    want(op("show security dataplane consistency"), "(in-sync)")


RUNNING = [
    "web match dynamic-application [junos:HTTP junos:SSL]", "web then permit",
    "nossh match application any dynamic-application junos:SSH", "nossh then deny",
    "names match dynamic-application [junos:DNS junos:NTP]", "names then permit",
]
CHANGED = RUNNING[:2] + [
    "shell match application any dynamic-application junos:SSH destination-address 192.0.2.2/32", "shell then permit",
] + RUNNING[2:] + ["all match dynamic-application any", "all then permit"]
LOOKUP = ("show security match-policies from-zone trust to-zone untrust source-ip 192.0.1.2 destination-ip 192.0.2.2 "
          "source-port 40000 ")


def configuration(op):
    """B1. Unified policies go in through the CLI, come back as they were typed, and reach the plugin."""
    cli = CLI()
    cli("configure")
    cli("load override", "\n".join(line for line in BASE.splitlines() if " policy web " not in line))
    cli("commit check")
    cli("commit")
    cli("exit")
    # The client: a policy written inside its edit level, then moved to the top.
    say(arcafwctl("configure", "edit security policies from-zone trust to-zone untrust policy web",
                  "set match dynamic-application [ junos:HTTP junos:SSL ]", "set then permit", "up",
                  "insert policy web before policy nossh", "top", "show | compare", "commit check", "commit", "exit"))
    expect_policies("B1", op, RUNNING)
    for line in rows("RULE"):
        say("B1 plugin: " + " ".join(line))
    cli("configure")
    for form in ("show configuration | display set", "show configuration"):
        cli("load override", op(form))
        if cli("show | compare").strip() != "No changes.":
            fail("B1", form, "does not load back as the same candidate", cli("show | compare"))
    # What the firewall cannot do is refused before it is committed.
    for lines, reason in (
            (["bad match dynamic-application junos:FACEBOOK"], "unsupported dynamic-application"),
            (["bad match dynamic-application [ junos:HTTP any ]"], "dynamic-application any cannot be combined"),
            (["bad match protocol tcp destination-port 80", "bad match dynamic-application junos:HTTP"],
             "cannot be combined with protocol/destination-port"),
            (["bad match dynamic-application junos:HTTP", "bad then permit inspect"],
             "cannot be combined with then permit inspect"),
            (["bad match dynamic-application junos:UNKNOWN", "bad then permit"], "has no default ports")):
        error = None
        for line in lines:
            reply = cli.ask(POLICY + line)
            if not reply["ok"]:
                error = reply["error"]
                break
        else:
            error = cli.refused("commit check", reason)
        say("B1 refused: %s: %s" % ("; ".join(lines), error.splitlines()[0]))
        if reason not in error:
            fail("B1", lines, error)
        cli("rollback 0")
    cli("exit")
    cli.close()
    expect_policies("B1 after the refusals", op, RUNNING)
    for query, needles in (
            ("destination-port 80 protocol tcp dynamic-application junos:HTTP", ("Action: permit", "Applied rule: trust/untrust/web")),
            ("destination-port 8000 protocol tcp dynamic-application junos:SSH", ("Action: deny", "Applied rule: trust/untrust/nossh")),
            ("destination-port 3128 protocol tcp dynamic-application junos:SSL", ("Action: deny",)),
            ("destination-port 80 protocol tcp", ("Action: permit", "Applied rule: pre-id-default-policy"))):
        want(op(LOOKUP + query), *needles)
    say("PASS B1: policies typed inside an edit level and reordered with insert are running in the order web, "
        "nossh, names; show configuration loads back unchanged in both forms; 5 unsupported combinations "
        "refused; match-policies answers for an identified and an unidentified flow; plugin in sync")


def base_policies(op, trust):
    """B2 and B3. What the three policies permit and refuse."""
    for family in PEERS:
        for kind, port, policy, application in (
                ("http", 80, "web", "junos:HTTP"), ("http", 8080, "web", "junos:HTTP"), ("tls", 443, "web", "junos:SSL"),
                ("resolver", 53, "names", "junos:DNS"), ("ntp", 123, "names", "junos:NTP")):
            permitted(op, trust, "B2", family, kind, port, policy, application)
    say("PASS B2: HTTP on 2 default ports, HTTPS, a name lookup and SNTP answered over IPv4 and IPv6, each under "
        "the policy of its application")
    for family in PEERS:
        # sshd speaks as soon as the connection opens, ssh-keyscan too, and it may try again.
        refused(op, trust, "B3", family, "ssh", 22, None, {"hit:nossh": 1})
        refused(op, trust, "B3", family, "ssh", 8000, None, {"denied": 1, "hit:nossh": 1}, loose=["denied"])
        refused(op, trust, "B3", family, "tls", 3128, "data", {"denied": 1, "default": 1})
        refused(op, trust, "B3", family, "http", 8081, "syn", {"hit:nossh": 1})
        refused(op, trust, "B3", family, "echo", 7000, "syn", {"hit:nossh": 1})
        refused(op, trust, "B3", family, "dns", 5353, None, {"default": 1})
        refused(op, trust, "B3", family, "ping", 0, None, {"default": 1})
    say("PASS B3: SSH refused on its port and on a port of HTTP, TLS on a port of HTTP closed when it was "
        "identified, and HTTP, an unknown service, DNS and ping outside every policy got no answer")


def change(op, trust):
    """B4. A private candidate adds policies while connections are open; rollback takes them away again."""
    held = permitted(op, trust, "B4 before the change", 4, "http", 80, "web", "junos:HTTP", hold=True)
    shared, private = CLI(), CLI()
    shared("configure")
    want(private("configure private"), "warning: uncommitted changes will be discarded on exit")
    for line in ("shell match destination-address 192.0.2.2/32", "shell match application any",
                 "shell match dynamic-application junos:SSH", "shell then permit",
                 "all match dynamic-application any", "all then permit"):
        private(POLICY + line)
    private("insert security policies from-zone trust to-zone untrust policy shell before policy nossh")
    say(private("show | compare"))
    say("B4 error: " + private.refused("commit", "configuration is locked by"))
    expect_policies("B4 under the lock", op, RUNNING)
    shared("exit")
    private("commit")
    private("exit")
    private.close()
    expect_policies("B4", op, CHANGED)
    if held.get("/held") != b"arca /held":
        fail("B4 the open connection did not survive the commit")
    session(op, "B4 the connection opened before the commit", held.source, "web", "junos:HTTP")
    for family in PEERS:
        for kind, port, policy, application in (
                ("http", 80, "web", "junos:HTTP"), ("http", 8081, "all", "junos:HTTP"), ("tls", 3128, "all", "junos:SSL"),
                ("echo", 7000, "all", "junos:UNKNOWN"), ("dns", 5353, "all", "junos:DNS"), ("ping", 0, "all", "junos:UNKNOWN")):
            permitted(op, trust, "B4", family, kind, port, policy, application)
    for port in (22, 8000):
        permitted(op, trust, "B4", 4, "ssh", port, "shell", "junos:SSH")
        refused(op, trust, "B4", 6, "ssh", port, None, {"denied": 1, "hit:nossh": 1}, loose=["denied"])
    say("PASS B4: a private commit was refused under the lock and applied after it; an open connection "
        "survived; dynamic-application any permitted what the other policies leave, SSH to one address was "
        "permitted by a policy inserted above the deny, and SSH elsewhere stayed refused")

    shared("configure")
    for step, expected, check in (("B4 rollback 1", RUNNING, refused), ("B4 rollback 1 again", CHANGED, permitted)):
        shared("rollback 1")
        say(shared("show | compare"))
        shared("commit")
        expect_policies(step, op, expected)
        for family in PEERS:
            if check is refused:
                refused(op, trust, step, family, "echo", 7000, "syn", {"hit:nossh": 1})
            else:
                permitted(op, trust, step, family, "echo", 7000, "all", "junos:UNKNOWN")
        if held.get("/held") != b"arca /held":
            fail(step, "the open connection did not survive")
    shared("exit")
    shared.close()
    held.close()
    say("PASS B4 rollback: rollback 1 removed the two policies and the unknown service got no answer; "
        "rollback 1 again restored them and it was answered; the open connection survived both")


def confirmed(op, trust):
    """B5. A deny committed above while a connection is being identified, and taken back at the deadline."""
    known = permitted(op, trust, "B5 before the change", 4, "http", 80, "web", "junos:HTTP", hold=True)
    before = counters()
    idle = Client(4, 80)
    session(op, "B5 a connection without data", idle.source, "pre-id-default-policy", "junos:UNKNOWN",
            "application not identified yet")
    want(op("show services application-identification counter"), "sessions-being-identified: 1\n")
    cli = CLI()
    cli("configure")
    cli(POLICY + "block match dynamic-application junos:HTTP")
    cli(POLICY + "block then deny")
    cli("insert security policies from-zone trust to-zone untrust policy block before policy web")
    say(cli("commit confirmed 1"))
    started = time.monotonic()
    want(op("show system status"), "Rollback deadline: ")
    session(op, "B5 after the commit", idle.source, "pre-id-default-policy", "junos:UNKNOWN")
    if known.get("/known") != b"arca /known":
        fail("B5 the identified connection lost its policy")
    reached = SERVED.get((PEERS[4][1], 80), 0)
    if idle.get("/appid") is not None or SERVED.get((PEERS[4][1], 80), 0) != reached:
        fail("B5 the request of the connection that was being identified was answered")
    REAL["refused"] += 1
    UNLOGGED.append(("%s:%d" % (PEERS[4][0], idle.source), "%s:80" % PEERS[4][1]))
    unwanted(op("show security flow session source-port %d" % idle.source), ":%d " % idle.source)
    idle.close(reset=True)
    changed("B5 the connection that was being identified", before, {"denied": 1, "hit:block": 1}, NOISY)
    refused(op, trust, "B5 confirmation pending", 6, "http", 80, "data", {"denied": 1, "hit:block": 1})
    permitted(op, trust, "B5 confirmation pending", 4, "tls", 443, "web", "junos:SSL")
    while "Rollback deadline: " in op("show system status"):
        if time.monotonic() - started > 90:
            fail("B5 the confirmation did not expire")
        time.sleep(1)
    say("B5: rolled back %.0f s after commit confirmed 1" % (time.monotonic() - started))
    expect_policies("B5 after the deadline", op, CHANGED)
    if cli("show | compare").strip() != "No changes.":
        fail("B5 the candidate kept the deny", cli("show | compare"))
    cli("exit")
    cli.close()
    for family in PEERS:
        permitted(op, trust, "B5 after the deadline", family, "http", 80, "web", "junos:HTTP")
    if known.get("/known") != b"arca /known":
        fail("B5 the identified connection did not survive the rollback")
    known.close()
    say("PASS B5: after commit confirmed 1 put a deny for junos:HTTP above, the connection that was being "
        "identified and a new one were closed at their request, the identified connection and HTTPS went on; "
        "at the deadline the deny was gone and HTTP was answered again")


def operations(op, trust):
    """B6. What the operational commands and the log say about the sessions of Part B."""
    known = permitted(op, trust, "B6", 4, "http", 80, "web", "junos:HTTP", hold=True)
    idle = Client(6, 443)
    ours, theirs = ":%d " % known.source, ":%d " % idle.source
    table = op("show security flow session")
    say(table)
    want(table, "APPLICATION", ours, theirs, "pre-id-default-policy")
    unwanted(want(op("show security flow session dynamic-application junos:HTTP"), ours), theirs)
    unwanted(want(op("show security flow session dynamic-application junos:UNKNOWN"), theirs), ours)

    def agree():
        now = counters()
        statistics = op("show services application-identification statistics applications")
        counter = op("show services application-identification counter")
        detail = op("show security policies detail")
        shown = dict(f for f in (line.split() for line in statistics.splitlines()[1:]) if len(f) == 2)
        shown.update(re.findall(r"^  (\S+): (\d+)$", counter, re.M))
        for name, key in (("pending", "sessions-being-identified"), ("denied", "sessions-closed-by-policy-after-identification"),
                          ("nosyn", "tcp-packets-without-syn-dropped"), ("ooo", "out-of-order-data-dropped"),
                          ("frag", "fragments-dropped")):
            shown[name] = shown.pop(key, None)
        for name, hits in re.findall(r"^Policy: \S*[|/](\S+)\n(?:  .*\n)*?  Hits: (\d+)$", detail, re.M):
            shown["hit:" + name] = hits
        expected = {k: str(v) for k, v in now.items() if k not in ("default", "sessions")}
        agree.seen = (statistics + counter, shown, expected)
        return shown == expected and counters() == now
    try:
        until(agree, "the daemon to show the counters of the plugin")
    except RuntimeError:
        say(op("show security policies detail"))
        fail("B6 counters", *agree.seen[1:])
    say(agree.seen[0])

    # The daemon asks the plugin for its events once a second.
    def event():
        event.seen = [line for line in op("show system events").splitlines()
                      if line.startswith("SEQ ") or ours in line]
        return len(event.seen) == 2
    until(event, "the session start in show system events")
    say("\n".join(event.seen))
    want(event.seen[0], "APPLICATION")
    want(event.seen[1], "START", "trust/untrust/web", "junos:HTTP")
    known.close()
    idle.close()

    # Every session that was permitted is in the log with its policy and
    # application; none that was closed while it was being identified is.
    time.sleep(2.5)
    log = (ROOT / "daemon.log").read_text()
    starts = [line for line in log.splitlines() if " session start " in " " + line]
    for policy, source, destination, application in LOGGED:
        # A ping has no ports.
        pattern = r"session start rule=\S*[|/]%s proto=\S+ source=%s destination=%s .*application=%s$" % (
            re.escape(policy), re.escape(source) if source else r"\S+",
            re.escape(destination) + ("" if destination.rpartition(":")[2].isdigit() else r"\S*"), re.escape(application))
        if not any(re.search(pattern, line) for line in starts):
            fail("B6 log lacks", policy, source, destination, application, starts[-20:])
    for source, destination in UNLOGGED:
        if any("source=%s destination=%s " % (source, destination) in line for line in starts):
            fail("B6 log has a session of", source, destination)
    closes = [line for line in log.splitlines() if "session close " in line and "source=%s:%d " % (PEERS[4][0], known.source) in line]
    say("\n".join(closes))
    if len(closes) != 1 or "reason=tcp-close application=junos:HTTP" not in closes[0]:
        fail("B6 close", closes)
    say("PASS B6: show security flow session lists the identified and the unidentified connection and filters "
        "on the application; the statistics, the counters and the policy hits shown are those of the plugin; "
        "the log has a start line with policy and application for %d sessions and none for %d flows that "
        "were refused" % (len(LOGGED), len(UNLOGGED)))


def real():
    """Part B: the daemon, its CLI and the stacks of the peers."""
    # The daemon looks for VPP where the package puts its sockets. The test
    # binary of Part A refuses those paths, so they appear only now.
    os.makedirs("/run/vpp", exist_ok=True)
    for name in ("api.sock", "cli.sock"):
        os.symlink(ROOT / name, "/run/vpp/" + name)
    trust, sshd = services()
    LAB["resolv.conf"] = resolver()
    LAB["host key"] = (ROOT / "ssh_host_ed25519_key.pub").read_text().split()[1]
    daemon_log = open(ROOT / "daemon.log", "w")
    cmd = [FIREWALLD, "-socket", ROOT / "cli-api", "-config", ROOT / "config.json",
           "-state", ROOT / "state.json", "-rescue", ROOT / "rescue.json",
           "-metrics-addr=", "-netconf-addr="]
    with subprocess.Popen(cmd, stderr=daemon_log) as daemon:
        try:
            for _ in range(100):
                if daemon.poll() is not None:
                    fail("daemon terminated")
                if (ROOT / "cli-api").exists():
                    break
                time.sleep(.05)
            else:
                fail("daemon readiness timeout")
            op = CLI()
            version = re.search("^arca-firewalld version: .*$", op("show version"), re.M)
            if not version:
                fail("show version", op("show version"))
            say(version.group(0))
            configuration(op)
            base_policies(op, trust)
            change(op, trust)
            confirmed(op, trust)
            operations(op, trust)
            op.close()
            if daemon.poll() is not None:
                fail("daemon terminated")
        except BaseException:
            say("".join((ROOT / "daemon.log").read_text().splitlines(True)[-40:]))
            raise
        finally:
            sshd.terminate()
            sshd.wait(timeout=10)
            daemon.terminate()
            daemon.wait(timeout=10)
    if daemon.returncode != 0:
        fail("daemon shutdown", daemon.returncode)
    say("PASS B: exchanges=%d answered=%d refused=%d left-unidentified=%d through the daemon, the plugin and the "
        "stacks of the peers" % (REAL["sent"], REAL["answered"], REAL["refused"],
                                 REAL["sent"] - REAL["answered"] - REAL["refused"]))


def sync_line(flow, node="a"):
    """The SYNC line of a flow in the export of a node."""
    start = "SYNC %s %s %d " % ("tcp" if flow.proto == 6 else "udp", HOSTS[4][0], flow.sport)
    found = [line for line in ctl("arca-fw", "export", "sessions", node=node).splitlines() if line.startswith(start)]
    if len(found) != 1:
        fail("no session of source port", flow.sport, node)
    return found[0] + "\n"


def delta(text):
    path = ROOT / "delta"
    path.write_text(text)
    return path


def delta_api(step, text, sessions):
    """Send a session delta through the Binary API socket of the standby with the generated bindings."""
    env = dict(os.environ, ARCA_TEST_ISOLATED_APPID_DIR=str(NODES["b"]), ARCA_TEST_APPID_DELTA=str(delta(text)))
    out = subprocess.run([TEST_BINARY, "-test.v", "-test.timeout=20s", "-test.run=^TestVPPApplicationDeltaLive$"],
                         env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT).stdout
    line = "binary API delta rows=%d sessions=%d" % (text.count("\n"), sessions)
    if "--- PASS: TestVPPApplicationDeltaLive " not in out or line not in out:
        fail(step, "binary API delta", line, out)
    for row in out.splitlines():
        if "binary API delta: " in row:
            say("%s binary API delta: %s" % (step, row.split("binary API delta: ")[1]))
    say("%s %s" % (step, line))


def standby(step, before, sessions, expected, **moved):
    """What the standby holds: sessions it was given, with their applications, and none it identified."""
    changed(step, before, dict(moved, sessions=sessions), node="b")
    got = applications("b")
    say("%s: standby applications %s" % (step, " ".join("%d=%s" % kv for kv in sorted(got.items()))))
    if got != {flow.sport: application for flow, application in expected.items()}:
        fail(step, "standby sessions", got)


def pair():
    """Part H: the sessions of the active node and their applications on the standby."""
    for node in NODES:
        for side in (1, 2):
            vpp("set", "ip", "neighbor", "host-edge%d" % side, HOSTS[4][side - 1], "02:00:00:00:0%d:02" % side,
                "static", node=node)
        apply("lease", "0", node=node)
        load(["plain permit tcp 9090 any any"] + MAIN, node=node)
    before = {node: counters(node) for node in NODES}

    # H1. Only the active node forwards and identifies.
    apply("lease", "120")
    known, pending, plain = Flow(4, 80), Flow(4, 443), Flow(4, 9090)
    dns, legacy = Flow(4, 53, 17), Flow(4, 41000, 17)
    run("H1 new flows", known.open() + [known.data(HTTP)] + pending.open() + plain.open() +
        [dns.udp(0, DNS), legacy.udp(0, b"hello")])
    active = changed("H1 active", before["a"], {
        "sessions": 5, "pending": 1, "junos:HTTP": 1, "junos:DNS": 1, "junos:UNKNOWN": 1,
        "hit:web": 1, "hit:plain": 1, "hit:names": 1, "hit:legacy": 1})
    changed("H1 standby", before["b"], {}, node="b")
    say("PASS H1: 5 flows delivered once by the active node: 3 identified, 1 being identified, 1 under a policy "
        "without an application; the fenced standby forwarded and counted nothing")

    # H2. A snapshot carries the application of each session. A session that
    # is still being identified is not in it.
    held = {known: "junos:HTTP", plain: "-", dns: "junos:DNS", legacy: "junos:UNKNOWN"}
    exported = [line.split() for line in ctl("arca-fw", "export", "sessions").splitlines() if line.startswith("SYNC ")]
    for f in exported:
        say("H2 export: %s %s:%s application=%s" % (f[1], f[2], f[3], f[16] if len(f) == 17 else "-"))
    if {int(f[3]): f[16] if len(f) == 17 else "-" for f in exported} != {flow.sport: a for flow, a in held.items()} \
            or any(len(f) not in (16, 17) for f in exported):
        fail("H2 export", exported)
    snapshot = ROOT / "snapshot"
    snapshot.write_text(ctl("arca-fw", "export", "sessions").strip() + "\n")
    for step in ("H2 snapshot", "H2 snapshot again"):
        apply("import", "sessions", snapshot, node="b")
        standby(step, before["b"], 4, held)
    binary_api("H2", "junos:DNS=1 junos:HTTP=1 junos:UNKNOWN=1 none=1", node="b")
    say("PASS H2: the snapshot has the 4 sessions that are past identification, each with its application; the "
        "standby holds them after importing it once and twice, and reports them through the Binary API")

    # H3. A delta adds and removes a session with its application: as the text
    # that the HA manager writes, then through the Binary API. The flow that
    # was being identified follows once it is identified.
    late = Flow(4, 443)
    run("H3 one more flow", late.open() + [late.data(TLS)])
    active = changed("H3 one more flow", active, {"sessions": 1, "junos:SSL": 1, "hit:web": 1})
    upsert = sync_line(late)
    remove = "DEL tcp %s %d %s 443 0\n" % (HOSTS[4][0], late.sport, HOSTS[4][1])
    if not upsert.endswith(" junos:SSL\n"):
        fail("H3 export", upsert)
    for step in ("H3 delta", "H3 delta again"):
        apply("sync", "sessions", delta(upsert), node="b")
        standby(step, before["b"], 5, held | {late: "junos:SSL"})
    apply("sync", "sessions", delta(remove), node="b")
    standby("H3 delta removed", before["b"], 4, held)
    run("H3 the flow that was being identified", [pending.data(TLS)])
    active = changed("H3 the flow that was being identified", active, {"pending": -1, "junos:SSL": 1, "hit:web": 1})
    held = held | {late: "junos:SSL", pending: "junos:SSL"}
    delta_api("H3 add", upsert + sync_line(pending), 6)
    standby("H3 binary API", before["b"], 6, held)
    delta_api("H3 repeat", upsert, 6)
    delta_api("H3 remove", remove, 5)
    standby("H3 binary API removed", before["b"], 5, {f: a for f, a in held.items() if f is not late})
    delta_api("H3 add again", upsert, 6)
    standby("H3", before["b"], 6, held)
    binary_api("H3", "junos:DNS=1 junos:HTTP=1 junos:SSL=2 junos:UNKNOWN=1 none=1", node="b")
    say("PASS H3: a session delta added, repeated and removed a session with its application on the standby, as "
        "text and through the Binary API, and brought the session that had been identified meanwhile")

    # H4. After the handoff the new active node forwards the sessions it was
    # given under their policies, and identifies new flows itself. A
    # connection it was never given has to start again.
    orphan = Flow(4, 80)
    run("H4 a flow that is not synchronized", orphan.open() + [orphan.data(HTTP)])
    active = changed("H4 a flow that is not synchronized", active, {"sessions": 1, "junos:HTTP": 1, "hit:web": 1})
    apply("lease", "0")
    run("H4 both fenced", [known.data(b"more")], dropped=[0])
    apply("lease", "120", node="b")
    now = counters("b")
    run("H4 established", [known.data(b"more"), known.data(b"answer", 1), pending.data(b"more"), late.data(b"more"),
                           plain.data(b"more"), dns.udp(1, DNS), legacy.udp(0, b"again"), orphan.data(b"more")],
        dropped=[7])
    now = changed("H4 established", now, {"nosyn": 1}, node="b")
    standby("H4 established", before["b"], 6, held, nosyn=1)
    fresh, shell = Flow(4, 80), Flow(4, 22)
    run("H4 new flows", fresh.open() + [fresh.data(HTTP), fresh.data(b"answer", 1)] + shell.open() + [shell.data(SSH)],
        dropped=[8])
    changed("H4 new flows", now, {"sessions": 1, "junos:HTTP": 1, "hit:web": 1, "denied": 1, "hit:nossh": 1}, node="b")
    expect_application("H4 new flow", fresh.sport, "junos:HTTP", node="b")
    changed("H4 old active", active, {}, node="a")
    say("PASS H4: the standby took over and forwarded 6 sessions with the applications it was given, dropped "
        "the data of a connection it was not given, identified a new HTTP flow and closed a new SSH flow; the "
        "fenced node forwarded and counted nothing")


def automatic():
    """H5. The HA managers and the witness synchronize the applications and elect the standby."""
    for node in NODES:
        apply("lease", "0", node=node)
        clear("H5", node=node)
    sh("ip", "link", "set", "lo", "up")
    token = secrets.token_hex(16)
    auth = {"Authorization": "Bearer " + token}
    children = []

    def status(path):
        request = urllib.request.Request("http://127.0.0.1:" + path, headers=auth)
        with urllib.request.urlopen(request, timeout=.5) as response:
            return json.load(response)

    def reached(check, what):
        def attempt():
            try:
                return check()
            except OSError:
                return False
        until(attempt, what)

    def current():
        return all(status(port + "/ha/status")["sync"] == "current" for port in ("9501", "9502"))

    try:
        children.append(subprocess.Popen([os.environ["VPP_TEST_WITNESS"], "-listen", "127.0.0.1:9500"],
                                         env=dict(os.environ, ARCA_WITNESS_TOKEN=token)))
        reached(lambda: "holder" in status("9500/lease/status"), "the witness")
        for name, role, port, peer_port in (("a", "active", "9501", "9502"), ("b", "standby", "9502", "9501")):
            env = dict(os.environ, ARCA_PAIR_CLI=str(NODES[name] / "cli.sock"), ARCA_PAIR_ID=name,
                       ARCA_PAIR_ROLE=role, ARCA_PAIR_ADDR="127.0.0.1:" + port,
                       ARCA_PAIR_PEER="http://127.0.0.1:" + peer_port, ARCA_PAIR_TOKEN=token)
            children.append(subprocess.Popen([os.environ["VPP_TEST_HA"], "-test.run=^TestPairManagerLive$", "-test.v"],
                                             env=env))
        reached(lambda: status("9500/lease/status")["holder"] == "a" and
                status("9501/ha/status")["active"] and not status("9502/ha/status")["active"], "node a to be active")
        before = {node: counters(node) for node in NODES}
        known, pending, dns = Flow(4, 80), Flow(4, 443), Flow(4, 53, 17)
        run("H5 new flows", known.open() + [known.data(HTTP)] + pending.open() + [dns.udp(0, DNS)])
        held = {known: "junos:HTTP", dns: "junos:DNS"}
        reached(lambda: len(applications("b")) == 2 and current(), "the managers to synchronize 2 sessions")
        standby("H5 synchronized by the managers", before["b"], 2, held)
        run("H5 the flow that was being identified", [pending.data(TLS)])
        held[pending] = "junos:SSL"
        reached(lambda: len(applications("b")) == 3 and current(), "the managers to synchronize the third session")
        standby("H5 identified and synchronized", before["b"], 3, held)
        changed("H5 active", before["a"], {"sessions": 3, "junos:HTTP": 1, "junos:DNS": 1, "junos:SSL": 1,
                                           "hit:web": 2, "hit:names": 1})
        start = time.monotonic()
        children[1].kill()
        children[1].wait()
        time.sleep(3.3)
        run("H5 active manager killed, both fenced", [known.data(b"more")], dropped=[0])
        reached(lambda: status("9500/lease/status")["holder"] == "b" and status("9502/ha/status")["active"],
                "node b to be active")
        run("H5 established", [known.data(b"more"), pending.data(b"more"), dns.udp(1, DNS)])
        elapsed = time.monotonic() - start
        standby("H5 established", before["b"], 3, held)
        fresh = Flow(4, 443)
        run("H5 new flow", fresh.open() + [fresh.data(TLS)])
        changed("H5 new flow", before["b"], {"sessions": 4, "junos:SSL": 1, "hit:web": 1}, node="b")
        if elapsed >= 8:
            fail("H5 election took", elapsed)
        say("HA_APPID H5 election a->b fenced=1 elapsed_ms=%.3f" % (elapsed * 1000))
        say("PASS H5: the HA managers synchronized 2 identified sessions, left out the one being identified and "
            "sent it once it was identified; after the election the standby forwarded the 3 sessions with their "
            "applications and identified a new flow")
    finally:
        for proc in reversed(children):
            proc.kill()
            proc.wait()


if PAIR:
    pair()
    if os.environ.get("VPP_TEST_HA") and os.environ.get("VPP_TEST_WITNESS"):
        automatic()
        say("PASS: application identification on an HA pair against two plugin processes, the HA managers and "
            "packets: sent=%d delivered=%d dropped=%d" % (TOTAL["sent"], TOTAL["delivered"], TOTAL["dropped"]))
    else:
        say("NOT_RUN H5: the HA managers need VPP_TEST_HA and VPP_TEST_WITNESS")
        say("PASS: application identification on an HA pair against two plugin processes and packets, without "
            "the HA managers: sent=%d delivered=%d dropped=%d" % (TOTAL["sent"], TOTAL["delivered"], TOTAL["dropped"]))
elif BRIDGE:
    plugin()
    say("PASS: application identification against the plugin and packets across a bridge domain, workers=%s" % WORKERS)
else:
    if not FIREWALLD or not ARCAFWCTL:
        sys.exit("a routed run requires VPP_TEST_FIREWALLD and VPP_TEST_ARCAFWCTL")
    plugin()
    real()
    say("PASS: application identification against the plugin, the daemon, its CLI and packets, workers=%s" % WORKERS)
