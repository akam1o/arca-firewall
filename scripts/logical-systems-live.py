"""Exercise logical systems with the real plugin, daemon and packets.

Runs only inside vpp-api-traffic.sh's private namespaces (VPP_TEST_LSYS=1).
Nothing is simulated. Each step prints what it sent and what arrived, and
stops at the first mismatch.

Part A loads hand-written directives into the plugin, because the daemon never
writes a rule that crosses two logical systems. Part B configures two logical
systems through the daemon's CLI and sends traffic through each.
"""
import ctypes
import json
import os
from pathlib import Path
import select
import re
import socket
import struct
import subprocess
import sys
import time
import urllib.request

if os.environ.get("ARCA_PRIVATE_PID") != "1" or os.getppid() != 1:
    sys.exit("requires isolated VPP lab")
ROOT = Path("/run/arca-traffic")
WORKERS = os.environ.get("VPP_TEST_WORKERS", "0")
WINDOW = 0.4
# A new session is admitted against counters that every worker updates. One
# flow at a time keeps the count exact; see "Session limits" in the guide.
GAP = 0.03
LIBC = ctypes.CDLL(None, use_errno=True)
HOME = os.open("/proc/self/ns/net", os.O_RDONLY)
PEER1, PEER2 = ("peer1", "192.0.1.2"), ("peer2", "192.0.2.2")
PEER1_V6, PEER2_V6 = ("peer1", "2001:db8:1::2"), ("peer2", "2001:db8:2::2")
# Part B: two tenants with the same addresses, each behind a VLAN of its own.
LS1A, LS1B = ("ls1a", "10.11.1.2"), ("ls1b", "10.11.2.2")
LS2A, LS2B = ("ls2a", "10.11.1.2"), ("ls2b", "10.11.2.2")
LS1A_V6, LS1B_V6 = ("ls1a", "2001:db8:11:1::2"), ("ls1b", "2001:db8:11:2::2")
LS2A_V6, LS2B_V6 = ("ls2a", "2001:db8:11:1::2"), ("ls2b", "2001:db8:11:2::2")
# Peer namespace -> the namespace whose eth0 carries its frames, and their VLAN.
TRUNK = {"peer1": ("peer1", 0), "peer2": ("peer2", 0),
         "ls1a": ("peer1", 11), "ls1b": ("peer2", 11), "ls2a": ("peer1", 12), "ls2b": ("peer2", 12)}
METRICS = "127.0.0.1:9101"


def fail(*what):
    raise RuntimeError(what)


def say(text):
    print(text, flush=True)


def in_namespace(name, make):
    """The socket that make() opens in a peer namespace."""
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


def ctl(*args):
    return subprocess.check_output(["vppctl", "-s", ROOT / "cli.sock", *args], text=True)


def vpp(*args):
    """A VPP command that prints nothing when it succeeds."""
    out = ctl(*args).strip()
    if out:
        fail("vppctl", args, out)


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


def rows(kind):
    return [line.split() for line in ctl("arca-fw", "show", "rules").splitlines() if line.startswith(kind + " ")]


def systems():
    """Data plane: system -> [sessions, maximum, reserved, limit drops, pool drops, isolation drops]."""
    return {r[1]: [int(v) for v in r[2:8]] for r in rows("LSYS")}


def stats():
    """Data plane: (default drops, session limit drops, sessions, session limit)."""
    r = rows("STATS")[0]
    return int(r[1]), int(r[2]), int(r[4]), int(r[5])


def sessions_by_system(names):
    """Sessions in the data plane by the logical system of the rule that admitted them."""
    out = {name: 0 for name in ["root", *names]}
    for r in (line.split() for line in ctl("arca-fw", "show", "sessions").splitlines()):
        if r and r[0] == "SESSION":
            owner = r[10].split(".")[0]
            out[owner if owner in names else "root"] += 1
    return out


def expect_systems(step, expected):
    """Check the counters of every system and that they agree with the session table."""
    got = systems()
    listed = sessions_by_system([n for n in got if n != "root"])
    say("%s: data plane %s sessions listed %s" % (step, got, listed))
    if got != expected:
        fail(step, "unexpected counters", got, expected)
    for name, row in got.items():
        if listed[name] != row[0]:
            fail(step, "the session count of %s differs from its sessions" % name, row[0], listed[name])
    if sum(row[0] for row in got.values()) != stats()[2]:
        fail(step, "the systems do not add up to the session total", got, stats())


RECEIVERS, WIRES, TRUNKS, NEXT_PORT, NEXT_LABEL = {}, {}, {}, [42000], [0]


def udp_socket(host, port):
    sock = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((host, port))
    return sock


def wire(namespace, device="eth0"):
    """Every frame that reaches a peer's device, whatever its addresses are."""
    if (namespace, device) not in WIRES:
        sock = in_namespace(namespace, lambda: socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)))
        sock.bind((device, 0))
        WIRES[namespace, device] = sock
    return WIRES[namespace, device]


def trunk(namespace):
    """Every frame on the link between the firewall and a peer, with its VLAN tag."""
    name = TRUNK[namespace][0]
    if name not in TRUNKS:
        sock = in_namespace(name, lambda: socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)))
        sock.bind(("eth0", 0))
        sock.setsockopt(263, 8, 1)  # SOL_PACKET, PACKET_AUXDATA
        TRUNKS[name] = sock
    return TRUNKS[name]


def drain(sock):
    got = []
    while select.select([sock], [], [], 0)[0]:
        got.append(sock.recvfrom(65535))
    return got


def vlans(sock, label=None):
    """The VLAN (0: untagged) of each frame with label that the firewall sent on a link."""
    out = []
    while select.select([sock], [], [], 0)[0]:
        frame, ancillary, _, meta = sock.recvmsg(65535, 64)
        if label is None or meta[2] == socket.PACKET_OUTGOING or label not in frame:
            continue
        vlan = 0
        for level, kind, data in ancillary:
            if level == 263 and kind == 8:
                status, _, _, _, _, tci, _ = struct.unpack("IIIHHHH", data[:20])
                if status & 0x10:  # TP_STATUS_VLAN_VALID
                    vlan = tci & 0xfff
        out.append(vlan)
    return out


class Flows:
    """UDP flows between two peers. The sockets stay open, so send() repeats the same 5-tuples."""

    def __init__(self, count, src, dst, dport=41000, sport=None):
        self.dst, self.dport = dst[1], dport
        key = (dst, dport)
        if key not in RECEIVERS:
            RECEIVERS[key] = in_namespace(dst[0], lambda: udp_socket(dst[1], dport))
        self.rx = RECEIVERS[key]
        self.wire = wire(dst[0])
        self.far, self.near, self.vlan = trunk(dst[0]), trunk(src[0]), TRUNK[dst[0]][1]
        self.tx = []
        for i in range(count):
            # A given source port makes two tenants send the same 5-tuples.
            port = NEXT_PORT[0] if sport is None else sport + i
            NEXT_PORT[0] += sport is None
            self.tx.append(in_namespace(src[0], lambda: udp_socket(src[1], port)))

    def send(self, step, received=None, replies=None, first=None, source=None):
        """Send one datagram per flow; check how many arrived, which, from where, and the replies."""
        sent = len(self.tx)
        received = sent if received is None else received
        replies = received if replies is None else replies
        NEXT_LABEL[0] += 1
        label = "arca-%d-" % NEXT_LABEL[0]
        drain(self.rx)
        drain(self.wire)
        vlans(self.far)
        vlans(self.near)
        payloads = {(label + "%d;" % i).encode(): i for i in range(sent)}
        for payload, i in payloads.items():
            if self.tx[i].sendto(payload, (self.dst, self.dport)) != len(payload):
                fail("short UDP send")
            time.sleep(GAP)
        time.sleep(WINDOW)
        got = {}
        for data, peer in drain(self.rx):
            if data not in payloads or payloads[data] in got:
                fail(step, "unexpected or duplicate datagram", data, peer)
            got[payloads[data]] = peer
        frames = sum(1 for frame, meta in drain(self.wire)
                     if meta[2] != socket.PACKET_OUTGOING and label.encode() in frame)
        # The firewall sent each datagram once, in the VLAN of the receiver
        # and in no other, and none back towards the sender.
        far, near = vlans(self.far, label.encode()), vlans(self.near, label.encode())
        if far != [self.vlan] * received or near:
            fail(step, "frames in another VLAN, or towards the sender", far, near)
        back = 0
        for i, peer in got.items():
            self.rx.sendto(b"reply %d" % i, peer)
        if got:
            time.sleep(WINDOW)
        for i in got:
            for data, peer in drain(self.tx[i]):
                if data != b"reply %d" % i or peer[:2] != (self.dst, self.dport):
                    fail(step, "invalid reply", data, peer)
                back += 1
        sources = sorted({peer[0] for peer in got.values()})
        say("%s: sent=%d received=%d wire=%d replies=%d%s expected received=%d replies=%d%s"
            % (step, sent, len(got), frames, back, " sources=%s" % sources if source else "",
               received, replies, " source=%s" % source if source else ""))
        if len(got) != received or frames != received or back != replies or (source and sources != [source]):
            say(ctl("arca-fw", "show", "rules"))
            fail(step, "unexpected delivery")
        if first is not None and sorted(got) != list(range(first)):
            fail(step, "the flows that were admitted first should be the ones delivered", sorted(got))


def load(text, update=False):
    """Give the plugin a configuration: replace everything, or update as a commit does."""
    path = ROOT / "lsys.conf"
    path.write_text(text)
    out = ctl("arca-fw", "update" if update else "load", path).strip()
    if out != "OK":
        fail("arca-fw", text, out)


def refused(text, reason):
    path = ROOT / "lsys.conf"
    path.write_text(text)
    out = ctl("arca-fw", "update", path).strip()
    if not out.startswith("ERR") or reason not in out:
        fail("expected the plugin to refuse", text, out)
    say("plugin refused: " + out)


PLUGIN = """FLOW %(limit)d 3600 30 300 30
IFACE host-edge1 LS1.trust
IFACE host-edge2 %(far)s.untrust
%(systems)s
ZONE_LSYS LS1.trust LS1
ZONE_LSYS %(far)s.untrust %(far)s
RULE LS1.trust %(far)s.untrust LS1.trust|%(far)s.untrust|p permit any 0 any any
"""


def plugin_config(far, systems, limit=1000):
    return PLUGIN % dict(far=far, limit=limit, systems="\n".join("LSYS " + s for s in systems))


def plugin():
    """Part A: the data plane by itself."""
    # A1. A rule and a route from one logical system into another: the
    # daemon writes neither, and the plugin drops the packets all the same.
    load(plugin_config("LS2", ["root 0 0", "LS1 0 0", "LS2 0 0"]))
    drops = stats()[0]
    Flows(8, PEER1, PEER2).send("A1 ipv4 into another logical system", received=0)
    Flows(4, PEER1_V6, PEER2_V6).send("A1 ipv6 into another logical system", received=0)
    Flows(4, PEER2, PEER1).send("A1 the reverse direction", received=0)
    expect_systems("A1", {"root": [0] * 6, "LS1": [0, 0, 0, 0, 0, 12], "LS2": [0, 0, 0, 0, 0, 4]})
    if stats()[0] - drops != 16:
        fail("A1 default drops", stats()[0] - drops)
    say("PASS A1: 16 packets towards another logical system sent, 0 delivered, 16 counted; no session was created")

    # A2. The same rule within one logical system forwards, up to its maximum.
    load(plugin_config("LS1", ["root 0 0", "LS1 4 0", "LS2 0 0"]))
    v4, v6 = Flows(6, PEER1, PEER2), Flows(2, PEER1_V6, PEER2_V6)
    v4.send("A2 ipv4, maximum 4", received=4, first=4)
    v6.send("A2 ipv6 over the maximum", received=0)
    expect_systems("A2", {"root": [0] * 6, "LS1": [4, 4, 0, 4, 0, 0], "LS2": [0] * 6})
    v4.send("A2 the same flows again", received=4, first=4)
    expect_systems("A2 again", {"root": [0] * 6, "LS1": [4, 4, 0, 6, 0, 0], "LS2": [0] * 6})
    if stats()[1] != 6:
        fail("A2 session limit drops", stats())
    say("PASS A2: 4 sessions admitted at maximum 4; 6 packets of further flows refused and counted")

    # A3. A commit that adds one system before LS1 and removes another keeps
    # the sessions and the counters of LS1, and a higher maximum admits more.
    load(plugin_config("LS1", ["root 0 0", "LS0 0 0", "LS1 4 0"]), update=True)
    expect_systems("A3 systems changed", {"root": [0] * 6, "LS0": [0] * 6, "LS1": [4, 4, 0, 6, 0, 0]})
    v4.send("A3 established flows", received=4, first=4)
    load(plugin_config("LS1", ["root 0 0", "LS0 0 0", "LS1 6 0"]), update=True)
    v4.send("A3 maximum 6", received=6)
    v6.send("A3 ipv6 over the maximum", received=0)
    expect_systems("A3", {"root": [0] * 6, "LS0": [0] * 6, "LS1": [6, 6, 0, 10, 0, 0]})
    say("PASS A3: sessions and counters of LS1 survived a change of the other systems; maximum 6 admitted 2 more")

    # A4. Sessions reserved for LS0 are not available to LS1.
    load(plugin_config("LS1", ["root 0 0", "LS0 0 6", "LS1 0 0"], limit=10), update=True)
    more = Flows(4, PEER1, PEER2)
    more.send("A4 table 10, 6 reserved for LS0, 6 in use", received=0)
    expect_systems("A4 reserved", {"root": [0] * 6, "LS0": [0, 0, 6, 0, 0, 0], "LS1": [6, 0, 0, 10, 4, 0]})
    load(plugin_config("LS1", ["root 0 0", "LS0 0 2", "LS1 0 0"], limit=10), update=True)
    more.send("A4 2 reserved for LS0", received=2, first=2)
    expect_systems("A4", {"root": [0] * 6, "LS0": [0, 0, 2, 0, 0, 0], "LS1": [8, 0, 0, 10, 6, 0]})
    v4.send("A4 established flows", received=6)
    say("PASS A4: LS1 was refused the 6 sessions reserved for LS0, then took the 2 that a smaller reservation freed")

    # A5. What the plugin refuses to load.
    base = plugin_config("LS1", ["root 0 0", "LS0 0 2", "LS1 0 0"], limit=10)
    refused(base + "LSYS LS3 5 6\n", "logical system reserves more than its maximum")
    refused(base + "".join("LSYS T%d 0 0\n" % i for i in range(32)), "too many logical systems")
    expect_systems("A5", {"root": [0] * 6, "LS0": [0, 0, 2, 0, 0, 0], "LS1": [8, 0, 0, 10, 6, 0]})
    say("PASS A5: a reservation above the maximum and a 33rd logical system were refused; "
        "the running configuration and its sessions stayed")

    ctl("arca-fw", "clear", "sessions")
    if stats()[2] != 0 or any(row[0] for row in systems().values()):
        fail("clear sessions left sessions charged", systems(), stats())
    # Part B starts from a data plane without logical systems.
    load("FLOW 1000 3600 30 300 30\n")
    if systems():
        fail("a load without logical systems left some", systems())


class CLI:
    """One connection to the daemon's CLI socket, as arcafwctl opens it for a login user."""

    def __init__(self, author="admin"):
        self.author = author
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(30)
        self.sock.connect(str(ROOT / "cli-api"))
        self.stream = self.sock.makefile("rwb", buffering=0)
        self.mode = "operational"

    def ask(self, line, content=""):
        req = dict(line=line, mode=self.mode, author=self.author, content=content)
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
            fail(self.author, line, reply["error"])
        return reply.get("output", "")

    def refused(self, line, *reasons, content=""):
        reply = self.ask(line, content)
        if reply["ok"] or not all(r in reply["error"] for r in reasons):
            fail("expected refusal", self.author, line, reasons, reply)
        say("%s> %s: %s" % (self.author, line, reply["error"].splitlines()[0]))
        return reply["error"]

    def close(self):
        self.stream.close()
        self.sock.close()


BASE = """set system host-name lsys-live
set system login class ls1-admin logical-system LS1
set system login class ls2-admin logical-system LS2
set system login user alice class ls1-admin
set system login user bob class ls2-admin
set system security-profile small flow-session maximum 4
set system security-profile small logical-system LS1
set security flow timeout udp 600
set security zones security-zone trust interfaces host-edge1
set security zones security-zone untrust interfaces host-edge2
set security policies from-zone trust to-zone untrust policy allow match source-address any
set security policies from-zone trust to-zone untrust policy allow match destination-address any
set security policies from-zone trust to-zone untrust policy allow match application any
set security policies from-zone trust to-zone untrust policy allow then permit
"""
# Both tenants get the same addresses; only the VLAN and the system differ.
TENANT = """set interfaces host-edge1 unit %(vlan)d vlan-id %(vlan)d
set interfaces host-edge1 unit %(vlan)d family inet address 10.11.1.1/24
set interfaces host-edge1 unit %(vlan)d family inet6 address 2001:db8:11:1::1/64
set interfaces host-edge2 unit %(vlan)d vlan-id %(vlan)d
set interfaces host-edge2 unit %(vlan)d family inet address 10.11.2.1/24
set interfaces host-edge2 unit %(vlan)d family inet6 address 2001:db8:11:2::1/64
set logical-systems %(name)s interfaces host-edge1 unit %(vlan)d
set logical-systems %(name)s interfaces host-edge2 unit %(vlan)d
set logical-systems %(name)s security zones security-zone trust interfaces host-edge1.%(vlan)d
set logical-systems %(name)s security zones security-zone untrust interfaces host-edge2.%(vlan)d
set logical-systems %(name)s security policies from-zone trust to-zone untrust policy allow match source-address any
set logical-systems %(name)s security policies from-zone trust to-zone untrust policy allow match destination-address any
set logical-systems %(name)s security policies from-zone trust to-zone untrust policy allow match application any
set logical-systems %(name)s security policies from-zone trust to-zone untrust policy allow then permit
"""
CONFIG = BASE + TENANT % dict(name="LS1", vlan=11) + TENANT % dict(name="LS2", vlan=12)
POLICY = "security policies from-zone trust to-zone untrust policy "


def tenant_peers():
    """A peer of its own for each side of each tenant, behind the VLAN of the tenant."""
    for name, (parent, vlan) in TRUNK.items():
        if not vlan:
            continue
        side = int(parent[-1])
        sh("ip", "netns", "add", name)
        sh("ip", "-n", parent, "link", "add", "link", "eth0", "name", "vlan%d" % vlan, "type", "vlan", "id", str(vlan))
        sh("ip", "-n", parent, "link", "set", "vlan%d" % vlan, "netns", name, "name", "eth0")
        # As for the other peers: no multicast of the peer's own in the counted window.
        sh("ip", "-n", name, "link", "set", "eth0", "addrgenmode", "none")
        sh("ip", "netns", "exec", name, "tc", "qdisc", "add", "dev", "eth0", "clsact")
        sh("ip", "netns", "exec", name, "tc", "filter", "add", "dev", "eth0", "egress", "protocol", "ipv6",
           "flower", "dst_ip", "ff02::16/128", "action", "drop")
        sh("ip", "-n", name, "link", "set", "eth0", "up")
        sh("ip", "-n", name, "addr", "add", "10.11.%d.2/24" % side, "dev", "eth0")
        sh("ip", "-n", name, "addr", "add", "2001:db8:11:%d::2/64" % side, "dev", "eth0", "nodad")
        for family, gateway in (("-4", "10.11.%d.1" % side), ("-6", "2001:db8:11:%d::1" % side)):
            sh("ip", "-n", name, "neigh", "replace", gateway, "lladdr", "02:00:00:00:0%d:01" % side,
               "nud", "permanent", "dev", "eth0")
            sh("ip", "-n", name, family, "route", "add", "default", "via", gateway, "dev", "eth0")


def neighbors(*vlans_):
    for vlan in vlans_:
        for side in (1, 2):
            for host in ("10.11.%d.2" % side, "2001:db8:11:%d::2" % side):
                vpp("set", "ip", "neighbor", "host-edge%d.%d" % (side, vlan), host, "02:00:00:00:0%d:02" % side, "static")


def profile(text):
    """show system security-profile: usage by (system, resource), and the drops by system."""
    use, drops, part = {}, {}, None
    for line in text.splitlines():
        f = line.split()
        if line.startswith("LOGICAL SYSTEM"):
            part = drops if "BETWEEN SYSTEMS" in line else use
        elif f and part is use:
            use[f[0], f[2]] = f[1], f[3], f[4], f[5]
        elif f and part is drops:
            drops[f[0]] = [int(v) for v in f[1:4]]
        if not f and part is use:
            part = None
    return use, drops


def expect_profile(step, op):
    """What the daemon reports of each system is what the data plane holds."""
    text = op("show system security-profile flow-session logical-system all")
    use, drops = profile(text)
    for name, row in systems().items():
        shown = "root-logical-system" if name == "root" else name
        got = use.get((shown, "flow-session"))
        expected = (str(row[0]), str(row[2]), str(row[1]) if row[1] else "-")
        if not got or got[1:] != expected or drops.get(shown) != row[3:6]:
            fail(step, "show system security-profile differs from the data plane", name, row, text)
    return text


def metrics():
    with urllib.request.urlopen("http://%s/metrics" % METRICS, timeout=10) as reply:
        return reply.read().decode()


def hits(text, policy):
    for line in text.splitlines():
        f = line.split()
        if f and f[0] == policy:
            return int(f[-1])
    fail("policy not shown", policy, text)


def listed(text):
    """The number of sessions that show security flow session summary adds up to."""
    return sum(int(line.split()[2]) for line in text.splitlines()[1:] if len(line.split()) == 5)


def committed(cli, *lines):
    for line in lines:
        cli(line)
    cli("commit check")
    return cli("commit")


def table(op, name):
    found = re.search(r"^set logical-systems %s table (\d+)$" % name, op("show configuration | display set"), re.M)
    if not found:
        fail("no table of", name)
    return found.group(1)


def systems_forward(op):
    """B1 and B2: two logical systems with the same addresses forward apart from each other."""
    root = CLI()
    root("configure")
    root("load override", CONFIG)
    root("commit check")
    root("commit")
    root("exit")
    version = re.search("^arca-firewalld version: .*$", op("show version"), re.M)
    if not version:
        fail("show version", op("show version"))
    say(version.group(0))
    neighbors(11, 12)
    zero = [0] * 6
    expect_systems("B1", {"root": zero, "LS1": [0, 4, 0, 0, 0, 0], "LS2": zero})
    want(op("show security dataplane consistency"), "(in-sync)")
    say(expect_profile("B1", op))
    for form in ("show configuration | display set", "show configuration"):
        shown = op(form)
        want(shown, "LS1", "LS2", "security-profile")
        root("configure")
        root("load override", shown)
        if root("show | compare").strip() != "No changes.":
            fail("B1: %s does not load back to the same configuration" % form, root("show | compare"))
        root("exit")
    say("PASS B1: two logical systems committed; the data plane holds the maximum of LS1; "
        "show configuration loads back unchanged in both forms")

    drops = stats()[0]
    flows = dict(root=Flows(2, PEER1, PEER2),
                 ls1v4=Flows(2, LS1A, LS1B, sport=43000), ls1v6=Flows(2, LS1A_V6, LS1B_V6, sport=43100),
                 ls1more=Flows(2, LS1A, LS1B, sport=43200),
                 ls2v4=Flows(2, LS2A, LS2B, sport=43000), ls2v6=Flows(2, LS2A_V6, LS2B_V6, sport=43100),
                 ls2more=Flows(2, LS2A, LS2B, sport=43200))
    flows["root"].send("B2 root system")
    flows["ls1v4"].send("B2 LS1 ipv4")
    flows["ls1v6"].send("B2 LS1 ipv6")
    flows["ls1more"].send("B2 LS1 over its maximum of 4", received=0)
    flows["ls2v4"].send("B2 LS2 ipv4, the 5-tuples of LS1")
    flows["ls2v6"].send("B2 LS2 ipv6, the 5-tuples of LS1")
    flows["ls2more"].send("B2 LS2 has no maximum")
    expect_systems("B2", {"root": [2, 0, 0, 0, 0, 0], "LS1": [4, 4, 0, 2, 0, 0], "LS2": [6, 0, 0, 0, 0, 0]})
    for name in ("root", "ls1v4", "ls1v6", "ls2v4", "ls2v6", "ls2more"):
        flows[name].send("B2 again: " + name)
    Flows(2, LS2B, LS2A).send("B2 LS2 untrust to trust, no policy", received=0)
    expect_systems("B2 again", {"root": [2, 0, 0, 0, 0, 0], "LS1": [4, 4, 0, 2, 0, 0], "LS2": [6, 0, 0, 0, 0, 0]})
    if stats()[0] - drops != 2:
        fail("B2 default drops", stats()[0] - drops)
    say("PASS B2: 2 + 4 + 6 sessions in three systems, the same 5-tuples in LS1 and LS2, each in its own VLAN; "
        "LS1 refused 2 flows over its maximum; LS2 was not limited by it")

    # Routes that the daemon never writes, from one system into another: the
    # firewall drops what follows them.
    one, two = table(op, "LS1"), table(op, "LS2")
    sh("ip", "-n", "ls2b", "addr", "add", "10.99.2.2/32", "dev", "eth0")
    leaks = [("ip", "route", "add", "10.11.2.0/24", "via", "10.11.2.2", "host-edge2.11"),
             ("ip", "route", "add", "2001:db8:11:2::/64", "via", "2001:db8:11:2::2", "host-edge2.11"),
             ("ip", "route", "add", "192.0.2.0/24", "table", two, "via", "192.0.2.2", "host-edge2"),
             ("ip", "route", "add", "10.99.2.0/24", "table", one, "via", "10.11.2.2", "host-edge2.12")]
    for route in leaks:
        vpp(*route)
    Flows(3, PEER1, LS1B, dport=41001).send("B2 root system into LS1, ipv4", received=0)
    Flows(2, PEER1_V6, LS1B_V6, dport=41001).send("B2 root system into LS1, ipv6", received=0)
    Flows(2, LS2A, PEER2, dport=41001).send("B2 LS2 into the root system", received=0)
    Flows(2, LS1A, ("ls2b", "10.99.2.2"), dport=41001).send("B2 LS1 into LS2", received=0)
    for route in leaks:
        vpp(route[0], route[1], "del", *route[3:])
    expect_systems("B2 between systems", {"root": [2, 0, 0, 0, 0, 5], "LS1": [4, 4, 0, 2, 0, 2], "LS2": [6, 0, 0, 0, 0, 2]})
    if stats()[0] - drops != 11:
        fail("B2 default drops", stats()[0] - drops)
    say(expect_profile("B2", op))
    for name, count in (("LS1", 4), ("LS2", 6)):
        text = op("show security flow session summary logical-system " + name)
        say(text)
        unwanted(text, "LS1", "LS2")
        if listed(text) != count:
            fail("B2 sessions shown of", name, text)
    if listed(op("show security flow session summary")) != 2:
        fail("B2 sessions shown of the root system", op("show security flow session summary"))
    want(op("show security flow session summary logical-system all"),
         "Logical system: root-logical-system\n", "Logical system: LS1\n", "Logical system: LS2\n")
    text = metrics()
    want(text, 'arca_firewall_logical_system_sessions_active{logical_system="root"} 2\n',
         'arca_firewall_logical_system_sessions_active{logical_system="LS1"} 4\n',
         'arca_firewall_logical_system_sessions_active{logical_system="LS2"} 6\n',
         'arca_firewall_logical_system_sessions_maximum{logical_system="LS1"} 4\n',
         'arca_firewall_logical_system_drops_total{logical_system="LS1",reason="maximum"} 2\n',
         'arca_firewall_logical_system_drops_total{logical_system="root",reason="isolation"} 5\n',
         'arca_firewall_logical_system_drops_total{logical_system="LS2",reason="isolation"} 2\n')
    say("PASS B2b: 9 packets that routes led into another system sent, 0 delivered, 9 counted by the sending "
        "system; show system security-profile, the sessions of each system and the metrics agree with the data plane")
    root.close()
    return flows


def tenants(op, flows):
    """B3: the users of a logical system see and change that system only."""
    alice, bob = CLI("alice"), CLI("bob")
    shown = alice("show configuration | display set")
    say(shown)
    want(shown, "set security zones security-zone trust interfaces host-edge1.11\n", "set " + POLICY + "allow then permit\n")
    unwanted(shown, "logical-systems", "LS1", "LS2", "host-name", "login", "security-profile", "host-edge1.12")
    unwanted(alice("show configuration"), "logical-systems", "LS2", "host-name", "host-edge1.12")
    text = alice("show security flow session summary")
    if listed(text) != 4:
        fail("B3 alice sees the sessions of LS1", text)
    use, drops = profile(alice("show system security-profile"))
    if {system for system, _ in use} != {"LS1"} or use["LS1", "flow-session"][1:] != ("4", "0", "4") or drops != {"LS1": [2, 0, 2]}:
        fail("B3 alice sees the resources of LS1", use, drops)
    unwanted(want(alice("show security policies"), "trust/untrust/allow"), "Default transit drops", "Session table")
    want(alice("show security policy-match from-zone trust to-zone untrust protocol udp source 10.11.1.2 "
               "destination 10.11.2.2 destination-port 41000"), "allow", "permit")
    denied = "permission denied"
    outside = ("show interfaces", "show route", "show system status", "show security dataplane consistency",
               "show security flow session logical-system LS2", "show security policies logical-system all",
               "show system security-profile logical-system LS2", "configure exclusive")
    for line in outside:
        alice.refused(line, denied)
    alice("configure")
    inside = ("set logical-systems LS2 security zones security-zone intruder",
              "set interfaces host-edge1 unit 13 vlan-id 13", "set system host-name taken",
              "set security flow session-limit 10", "delete system security-profile small",
              "commit confirmed 1", "rollback 1")
    for line in inside:
        alice.refused(line)
    alice.refused("load override", denied, content=shown)
    alice("set security zones security-zone trust interfaces host-edge1.12")
    alice.refused("commit check", "is not an interface of the logical system")
    alice("rollback")
    alice("load set", shown)
    if alice("show | compare").strip() != "No changes.":
        fail("B3: show configuration | display set of LS1 does not load back unchanged", alice("show | compare"))
    say("PASS B3a: alice sees LS1 only, is refused %d commands about the firewall or another system, and "
        "loads her own configuration back unchanged" % (len(outside) + len(inside) + 2))

    before = systems()
    out = committed(alice, "set applications application blocked protocol udp destination-port 41002",
                    "set " + POLICY + "block match source-address any destination-address any application blocked",
                    "set " + POLICY + "block then deny",
                    "insert " + POLICY + "block before policy allow")
    say(out)
    if systems() != before:
        fail("B3 the commit of alice changed sessions or counters", before, systems())
    Flows(3, LS1A, LS1B, dport=41002).send("B3 LS1 to the port alice blocked", received=0)
    more = Flows(2, LS2A, LS2B, dport=41002)
    more.send("B3 LS2 to the same port")
    flows["ls2blocked"] = more
    for name in ("root", "ls1v4", "ls1v6", "ls2v4", "ls2v6", "ls2more"):
        flows[name].send("B3 established: " + name)
    text = alice("run show security policies")
    say(text)
    if hits(text, "trust/untrust/block") != 3:
        fail("B3 the policy of alice counted", text)
    unwanted(bob("show configuration | display set"), "blocked", "block ")
    want(op("show configuration | display set"),
         "set logical-systems LS1 " + POLICY + "block then deny\n",
         "set logical-systems LS1 applications application blocked protocol udp destination-port 41002\n")
    expect_systems("B3", {"root": [2, 0, 0, 0, 0, 5], "LS1": [4, 4, 0, 2, 0, 2], "LS2": [8, 0, 0, 0, 0, 2]})
    say("PASS B3b: alice's policy dropped 3 of 3 packets in LS1 and counted them; the same port in LS2 and "
        "the 12 established flows of the three systems were delivered")

    # Two users of two systems, and two of the same system.
    bob("configure")
    alice("set security address-book global address a-net 10.11.1.0/24")
    bob("set security address-book global address b-net 10.11.1.0/24")
    unwanted(bob("show | compare"), "a-net")
    alice("commit")
    bob("commit")
    want(op("show configuration | display set"),
         "set logical-systems LS1 security address-book global address a-net 10.11.1.0/24\n",
         "set logical-systems LS2 security address-book global address b-net 10.11.1.0/24\n")
    second = CLI("alice")
    second("configure")
    alice("set " + POLICY + "block description first")
    second("set " + POLICY + "block description second")
    alice("commit")
    second.refused("commit", "conflict", "nothing was committed")
    want(second("update"), "update complete; the private change was kept")
    second("commit")
    want(alice("run show configuration | display set"), "policy block description second\n")
    second("exit")
    second.close()

    # The root system holds the lock, has uncommitted changes, or awaits a confirmation.
    root = CLI()
    root("configure exclusive")
    alice("set security address-book global address c-net 10.11.3.0/24")
    alice.refused("commit", "configuration is locked by")
    root("exit")
    root("configure")
    root("set system host-name not-committed")
    alice.refused("commit", "configuration is locked by")
    root("exit")
    alice.refused("commit", "the shared candidate has uncommitted changes")
    root("configure")
    root("rollback")
    root("exit")
    alice("commit")
    want(op("show configuration | display set"), "set system host-name lsys-live\n",
         "set logical-systems LS1 security address-book global address c-net 10.11.3.0/24\n")
    audit = op("show system audit limit 400")
    want(audit, "[logical-system LS1]", "[logical-system LS2]")
    want(op("show security dataplane consistency"), "(in-sync)")
    expect_systems("B3 commits", {"root": [2, 0, 0, 0, 0, 5], "LS1": [4, 4, 0, 2, 0, 2], "LS2": [8, 0, 0, 0, 0, 2]})
    say("PASS B3c: commits of alice and bob both in operation; a conflict within LS1 refused, then updated and "
        "committed; alice refused under the lock and the uncommitted changes of the root system")
    alice("exit")
    bob("exit")
    root.close()
    return alice, bob


def root_changes(op, flows, alice, bob):
    """B4 to B7: what the root system changes for a logical system, and source NAT in two systems."""
    root = CLI()
    root("configure")
    committed(root, "set system security-profile small flow-session maximum 8")
    flows["ls1more"].send("B4 LS1 with a maximum of 8")
    expect_systems("B4 maximum", {"root": [2, 0, 0, 0, 0, 5], "LS1": [6, 8, 0, 2, 0, 2], "LS2": [8, 0, 0, 0, 0, 2]})

    root("set logical-systems LS2 " + POLICY + "allow then deny")
    say(root("commit confirmed 1"))
    started = time.monotonic()
    root("exit")
    want(op("show system status"), "Rollback deadline: ")
    late = Flows(2, LS2A, LS2B)
    late.send("B4 LS2 while its policy denies", received=0)
    bob("configure")
    bob("set security address-book global address d-net 10.11.4.0/24")
    bob.refused("commit", "a confirmed commit of the root system is pending")
    for name in ("root", "ls1v4", "ls1v6", "ls1more"):
        flows[name].send("B4 pending: " + name)
    pending = systems()
    say("B4 pending: data plane %s" % pending)
    if pending["LS1"] != [6, 8, 0, 2, 0, 2] or pending["root"] != [2, 0, 0, 0, 0, 5] or pending["LS2"][0] != 0:
        fail("B4 the sessions that the denied policy admitted should be gone, and no others", pending)
    while "Rollback deadline: " in op("show system status"):
        if time.monotonic() - started > 90:
            fail("the confirmation did not expire")
        time.sleep(1)
    say("B4: rolled back %.0f s after commit confirmed 1" % (time.monotonic() - started))
    want(op("show configuration | display set"), "set logical-systems LS2 " + POLICY + "allow then permit\n")
    late.send("B4 LS2 after the rollback")
    bob("commit")
    bob("exit")
    for name in ("root", "ls1v4", "ls1v6", "ls1more"):
        flows[name].send("B4 after the rollback: " + name)
    root("configure")
    committed(root, "set system security-profile small flow-session maximum 9")
    if systems()["LS1"][1] != 9:
        fail("B4 maximum 9", systems())
    root("rollback 1")
    changed = [l for l in root("show | compare").splitlines() if l[:1] in "+-" and l[:3] not in ("+++", "---")]
    if [l.split() for l in changed] != [["+", "maximum", "8;"], ["-", "maximum", "9;"]]:
        fail("B4 rollback 1 should change the maximum alone", changed)
    root("commit")
    expect_systems("B4", {"root": [2, 0, 0, 0, 0, 5], "LS1": [6, 8, 0, 2, 0, 2], "LS2": [2, 0, 0, 0, 0, 2]})
    want(op("show security dataplane consistency"), "(in-sync)")
    say("PASS B4: a higher maximum admitted 2 more flows in LS1; commit confirmed of a deny in LS2 dropped "
        "2 of 2, refused bob's commit, and rolled back by itself; rollback 1 restored the maximum; "
        "the sessions of the root system and LS1 stayed throughout")

    # B5. Sessions reserved for LS2 are not available to the others.
    total = stats()[2]
    committed(root, "set security flow session-limit %d" % (total + 4),
              "set system security-profile held flow-session reserved 6",
              "set system security-profile held logical-system LS2")
    expect_systems("B5 reserved", {"root": [2, 0, 0, 0, 0, 5], "LS1": [6, 8, 0, 2, 0, 2], "LS2": [2, 0, 6, 0, 0, 2]})
    Flows(2, LS1A, LS1B).send("B5 LS1, what is left is reserved for LS2", received=0)
    Flows(1, PEER1, PEER2).send("B5 root system, what is left is reserved for LS2", received=0)
    Flows(4, LS2A, LS2B).send("B5 LS2 within its reservation")
    Flows(1, LS2A, LS2B).send("B5 LS2, the firewall is full", received=0)
    expect_systems("B5", {"root": [2, 0, 0, 0, 1, 5], "LS1": [6, 8, 0, 2, 2, 2], "LS2": [6, 0, 6, 0, 1, 2]})
    say(expect_profile("B5", op))
    committed(root, "delete system security-profile held", "delete security flow session-limit")
    Flows(1, LS1A, LS1B).send("B5 LS1 without the reservation")
    expect_systems("B5 released", {"root": [2, 0, 0, 0, 1, 5], "LS1": [7, 8, 0, 2, 2, 2], "LS2": [6, 0, 0, 0, 1, 2]})
    say("PASS B5: with 6 sessions reserved for LS2 and 4 free, LS1 and the root system were refused 3 of 3 "
        "new flows and LS2 admitted 4 of 5; without the reservation LS1 was admitted again")

    # B6. Source NAT and a static route that the users of two systems configure.
    committed(root, "set system security-profile small flow-session maximum 14",
              "set system security-profile small nat-source-rule maximum 1")
    root("exit")
    for name in ("ls1b", "ls2b"):
        sh("ip", "-n", name, "neigh", "replace", "10.11.2.77", "lladdr", "02:00:00:00:02:01",
           "nud", "permanent", "dev", "eth0")
    nat = "set security nat source rule-set out "
    rule = (nat + "from zone trust", nat + "to zone untrust", nat + "rule r1 match source-address 10.11.1.0/24",
            nat + "rule r1 then source-nat address 10.11.2.77")
    alice("configure")
    committed(alice, *rule)
    Flows(2, LS1A, LS1B, sport=43300).send("B6 LS1 with the rule of alice", source="10.11.2.77")
    plain = Flows(2, LS2A, LS2B, sport=43300)
    plain.send("B6 LS2, the 5-tuples of LS1, not translated", source="10.11.1.2")
    bob("configure")
    committed(bob, *rule)
    Flows(2, LS2A, LS2B, sport=43400).send("B6 LS2 with the same rule and address", source="10.11.2.77")
    Flows(2, LS1A, LS1B, sport=43400).send("B6 LS1, the 5-tuples of LS2", source="10.11.2.77")
    flows["ls1v4"].send("B6 established before the rule of alice", source="10.11.1.2")
    plain.send("B6 established before the rule of bob", source="10.11.1.2")
    text = alice("run show security nat")
    say(text)
    unwanted(want(text, "r1", "10.11.2.77"), "LS1", "LS2")
    use, _ = profile(alice("run show system security-profile"))
    if use["LS1", "nat-source-rule"] != ("small", "1", "0", "1"):
        fail("B6 alice sees the NAT rules of LS1", use)
    # Both tenants have a host at 10.77.0.2; only LS1 gets a route to it.
    for name in ("ls1b", "ls2b"):
        sh("ip", "-n", name, "addr", "add", "10.77.0.2/32", "dev", "eth0")
    committed(alice, "set routing-options static route 10.77.0.0/24 next-hop 10.11.2.2")
    # The daemon installs static routes in its poll, once per second.
    one, two = table(op, "LS1"), table(op, "LS2")
    deadline = time.monotonic() + 5
    while "10.77.0.0/24" not in ctl("show", "ip", "fib", "table", one, "10.77.0.0/24"):
        if time.monotonic() > deadline:
            fail("B6 the static route of alice is not in table", one)
        time.sleep(0.1)
    unwanted(ctl("show", "ip", "fib", "table", two, "10.77.0.0/24"), "10.77.0.0/24")
    Flows(1, LS1A, ("ls1b", "10.77.0.2")).send("B6 LS1 through the static route of alice", source="10.11.2.77")
    Flows(1, LS2A, ("ls2b", "10.77.0.2")).send("B6 LS2 has no such route", received=0)
    alice("set " + nat[4:] + "rule r2 match source-address 10.11.9.0/24")
    alice("set " + nat[4:] + "rule r2 then source-nat address 10.11.2.78")
    alice.refused("commit", "2 nat-source-rule entries, more than the maximum 1")
    alice("rollback")
    alice("exit")
    bob("exit")
    want(op("show configuration | display set"),
         "set logical-systems LS1 security nat source rule-set out rule r1 then source-nat address 10.11.2.77\n",
         "set logical-systems LS2 security nat source rule-set out rule r1 then source-nat address 10.11.2.77\n",
         "set logical-systems LS1 routing-options static route 10.77.0.0/24 next-hop 10.11.2.2\n")
    unwanted(op("show configuration | display set"), "set logical-systems LS2 routing-options")
    expect_systems("B6", {"root": [2, 0, 0, 0, 1, 5], "LS1": [12, 14, 0, 2, 2, 2], "LS2": [10, 0, 0, 0, 1, 2]})
    want(op("show security dataplane consistency"), "(in-sync)")
    say("PASS B6: the source NAT rules of alice and bob translated 6 of 6 new flows to the same address, each in "
        "its own system; flows without a rule and established flows kept their address; the static route of alice "
        "forwarded 1 of 1 in LS1 and 0 of 1 in LS2; a second rule over the maximum of 1 was refused")

    # B7. The root system removes LS2.
    root("configure")
    committed(root, "delete system login user bob", "delete system login class ls2-admin", "delete logical-systems LS2")
    root("exit")
    neighbors(11)
    got = systems()
    say("B7: data plane %s" % got)
    if got != {"root": [2, 0, 0, 0, 1, 5], "LS1": [12, 14, 0, 2, 2, 2]} or stats()[2] != 14:
        fail("B7 the sessions of LS2 should be gone with it, and no others", got, stats())
    drops = stats()[0]
    flows["ls2v4"].send("B7 the flows of LS2 after it is removed", received=0)
    if stats()[0] - drops != 2:
        fail("B7 default drops", stats()[0] - drops)
    for name in ("root", "ls1v4", "ls1v6", "ls1more"):
        flows[name].send("B7 established: " + name)
    Flows(1, LS1A, LS1B).send("B7 LS1 new flow", source="10.11.2.77")
    op.refused("show security flow session logical-system LS2", "is not defined")
    unwanted(op("show configuration | display set"), "LS2", "bob")
    if listed(alice("show security flow session summary")) != 13:
        fail("B7 alice sees the sessions of LS1", alice("show security flow session summary"))
    want(op("show security dataplane consistency"), "(in-sync)")
    say("PASS B7: LS2 removed with its 10 sessions; its flows are dropped; the root system and LS1 kept "
        "their 14 sessions and forward")
    for cli in (root, alice, bob):
        cli.close()


def exercise(daemon):
    plugin()
    tenant_peers()
    cmd = [daemon, "-socket", ROOT / "cli-api", "-config", ROOT / "config.json",
           "-state", ROOT / "state.json", "-rescue", ROOT / "rescue.json",
           "-metrics-addr=" + METRICS, "-netconf-addr="]
    with subprocess.Popen(cmd) as process:
        try:
            for _ in range(100):
                if process.poll() is not None:
                    fail("daemon terminated")
                if (ROOT / "cli-api").exists():
                    break
                time.sleep(.05)
            else:
                fail("daemon readiness timeout")
            op = CLI()
            flows = systems_forward(op)
            root_changes(op, flows, *tenants(op, flows))
            op.close()
            if process.poll() is not None:
                fail("daemon terminated")
        finally:
            process.terminate()
            process.wait(timeout=10)
    if process.returncode != 0:
        fail("daemon shutdown", process.returncode)


say(ctl("arca-fw", "show", "datapath").split(" packets=")[0])
exercise(sys.argv[1])
say("PASS: logical systems against the real daemon, plugin and packets, workers=%s" % WORKERS)
