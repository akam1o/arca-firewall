"""Exercise the Junos-style CLI and source-nat interface with the real daemon.

Runs only inside vpp-api-traffic.sh's private namespaces (VPP_TEST_JUNOS_CLI=1).
The daemon, the plugin and the packets are real; nothing is simulated. Each
step prints what it sent and what arrived, and stops at the first mismatch.
"""
import ctypes
import json
import os
from pathlib import Path
import re
import select
import socket
import subprocess
import sys
import time

if os.environ.get("ARCA_PRIVATE_PID") != "1" or os.getppid() != 1:
    sys.exit("requires isolated VPP lab")
ROOT = Path("/run/arca-traffic")
TOKEN = "junos-live-token-1"
MASK = "********"
PEER1, PEER1_V6 = "192.0.1.2", "2001:db8:1::2"
PEER2, PEER2_V6 = "192.0.2.2", "2001:db8:2::2"
VPP_MAC, PEER2_MAC = "02:00:00:00:02:01", "02:00:00:00:02:02"
WINDOW = 0.4
LIBC = ctypes.CDLL(None, use_errno=True)
HOME = os.open("/proc/self/ns/net", os.O_RDONLY)
BASE = """set system host-name junos-live
set system auth api-token live token %s role read-only
set security zones security-zone trust interfaces host-edge1
set security zones security-zone untrust interfaces host-edge2
set security policies from-zone trust to-zone untrust policy allow match source-address any
set security policies from-zone trust to-zone untrust policy allow match destination-address any
set security policies from-zone trust to-zone untrust policy allow match application any
set security policies from-zone trust to-zone untrust policy allow then permit
set security nat source rule-set out from zone trust
set security nat source rule-set out to zone untrust
set security nat source rule-set out rule r1 match source-address 192.0.1.0/24
set security nat source rule-set out rule r1 then source-nat interface""" % TOKEN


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


def neighbors():
    # VPP drops the neighbors of a prefix it removes and of a link that goes down.
    vpp("set", "ip", "neighbor", "host-edge2", PEER2, PEER2_MAC, "static")
    vpp("set", "ip", "neighbor", "host-edge2", PEER2_V6, PEER2_MAC, "static")


def nat_interfaces():
    """(interface -> address or "-", packets dropped for want of an address)."""
    rows = [line.split() for line in ctl("arca-fw", "show", "nat-interface").splitlines()]
    drops = [int(r[1]) for r in rows if r and r[0] == "NATIF_DROPS"]
    if len(drops) != 1:
        fail("arca-fw show nat-interface", rows)
    return {r[1]: r[3] for r in rows if r and r[0] == "NATIF"}, drops[0]


def nat_failures():
    stats = next(l.split() for l in ctl("arca-fw", "show", "rules").splitlines() if l.startswith("STATS "))
    return int(stats[3])


def sessions_from(address):
    rows = [line.split() for line in ctl("arca-fw", "show", "sessions").splitlines()]
    return sum(1 for r in rows if r and r[0] == "SESSION" and r[6] == address)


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


RECEIVERS, NEXT_PORT, NEXT_LABEL = {}, [42000], [0]


def udp_socket(host, port):
    sock = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((host, port))
    return sock


def drain(sock):
    got = []
    while select.select([sock], [], [], 0)[0]:
        got.append(sock.recvfrom(65535))
    return got


class Flows:
    """UDP flows from peer1 to peer2. The sockets stay open, so send() repeats the same 5-tuples."""

    def __init__(self, count, dst=PEER2, src=PEER1, dport=41000):
        self.dst, self.dport = dst, dport
        if (dst, dport) not in RECEIVERS:
            RECEIVERS[dst, dport] = in_namespace("peer2", lambda: udp_socket(dst, dport))
        self.rx = RECEIVERS[dst, dport]
        self.tx = []
        for _ in range(count):
            port = NEXT_PORT[0]
            NEXT_PORT[0] += 1
            self.tx.append(in_namespace("peer1", lambda: udp_socket(src, port)))

    def send(self, step, sources, received=None, replies=None):
        """Send one datagram per flow; check what peer2 received, from where, and the replies."""
        sent = len(self.tx)
        received = sent if received is None else received
        replies = received if replies is None else replies
        NEXT_LABEL[0] += 1
        label = "arca-%d-" % NEXT_LABEL[0]
        drain(self.rx)
        drain(WIRE)
        payloads = {}
        for i, tx in enumerate(self.tx):
            payloads[(label + "%d;" % i).encode()] = i
        for payload, i in payloads.items():
            if self.tx[i].sendto(payload, (self.dst, self.dport)) != len(payload):
                fail("short UDP send")
        time.sleep(WINDOW)
        got = {}
        for data, peer in drain(self.rx):
            if data not in payloads or payloads[data] in got:
                fail(step, "unexpected or duplicate datagram", data, peer)
            got[payloads[data]] = peer
        # Frames that reached peer2's NIC, whatever their addresses are.
        wire = sum(1 for frame, meta in drain(WIRE) if meta[2] != socket.PACKET_OUTGOING and label.encode() in frame)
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
        seen = sorted({peer[0] for peer in got.values()})
        say("%s: sent=%d received=%d wire=%d replies=%d sources=%s expected received=%d replies=%d sources=%s"
            % (step, sent, len(got), wire, back, seen, received, replies, sorted(sources)))
        if len(got) != received or wire != received or back != replies or seen != sorted(sources):
            say(ctl("show", "ip6" if ":" in self.dst else "ip", "fib", self.dst))
            say(ctl("arca-fw", "show", "rules"))
            fail(step, "unexpected delivery")


def tcp(step, count, source):
    listener = in_namespace("peer2", lambda: socket.create_server((PEER2, 41001)))
    listener.settimeout(3)
    seen = []
    for _ in range(count):
        port = NEXT_PORT[0]
        NEXT_PORT[0] += 1
        client = in_namespace("peer1", lambda: socket.create_connection((PEER2, 41001), 3, (PEER1, port)))
        server, peer = listener.accept()
        server.settimeout(3)
        client.sendall(b"ping")
        if server.recv(16) != b"ping":
            fail(step, "TCP request")
        server.sendall(b"pong")
        if client.recv(16) != b"pong":
            fail(step, "TCP reply")
        seen.append(peer[0])
        client.close()
        server.close()
    listener.close()
    say("%s: tcp connections=%d established=%d sources=%s expected source=%s"
        % (step, count, len(seen), sorted(set(seen)), source))
    if seen != [source] * count:
        fail(step, "unexpected TCP source")


def wait_route(prefix, via):
    """The daemon installs a static route within a second of the commit."""
    for _ in range(50):
        if "via " + via in ctl("show", "ip", "fib", prefix):
            return
        time.sleep(.1)
    fail("route not installed", prefix, via, ctl("show", "ip", "fib", prefix))


def expect_interfaces(step, edge2, unit7=None):
    """Check the address VPP translates to on each output interface; return the drop counter."""
    expected = {"host-edge2": edge2}
    if unit7:
        expected["host-edge2.7"] = unit7
    rows, drops = nat_interfaces()
    say("%s: data plane %s drops=%d" % (step, rows, drops))
    if rows != expected:
        fail(step, "unexpected interface addresses", rows, expected)
    return drops


def closed_for_address(op):
    """Sequence numbers of the sessions closed because their address was removed."""
    return {line.split()[0] for line in op("show system events").splitlines() if "nat-address-removed" in line}


def configuration(op):
    """E2E 1: show configuration, load it back, and load a changed copy."""
    version = op("show version")
    say(version)
    want(version, "Hostname: junos-live\n", "Product: arca-firewall\n", "Git commit: ", "Build: ")
    for label in ("arca-firewalld version", "VPP version", "VPP plugin version"):
        value = re.search("^%s: (.*)$" % label, version, re.M)
        if not value or not value.group(1) or value.group(1).startswith(("unknown", "unavailable", "not loaded")):
            fail("show version", label, version)
    shown = op("show configuration")
    want(shown, MASK, "host-name junos-live;")
    unwanted(shown, TOKEN)
    want(op("show configuration | display set"), "set system host-name junos-live\n",
         "set security nat source rule-set out rule r1 then source-nat interface\n")
    part = op("show configuration security nat source rule-set out rule r1 then")
    if part != "source-nat {\n    interface;\n}\n":
        fail("show configuration <path>", part)
    match = op("show security match-policies from-zone trust to-zone untrust source-ip 192.0.1.2 "
               "destination-ip 192.0.2.2 source-port 42000 destination-port 41000 protocol udp")
    say(match)
    want(match, "allow", "permit")
    cli = CLI()
    cli("configure")
    cli("load override", shown)
    if cli("show | compare").strip() != "No changes.":
        fail("load override of show configuration changed the candidate", cli("show | compare"))
    cli("load override", shown.replace("host-name junos-live;", "host-name junos-loaded;"))
    compare = cli("show | compare")
    say(compare)
    want(compare, "-    host-name junos-live;", "+    host-name junos-loaded;")
    changed = [l for l in compare.splitlines() if l[:1] in "+-" and l[:3] not in ("+++", "---")]
    if len(changed) != 2:
        fail("load override changed more than the host name", compare)
    cli("commit")
    want((ROOT / "config.json").read_text(), TOKEN, "junos-loaded")
    want(op("show configuration system"), "host-name junos-loaded;", MASK)
    cli("load merge", "system {\n    host-name junos-merged;\n}\n")
    want(cli("show | compare"), "+    host-name junos-merged;")
    cli("rollback 0")
    if cli("show | compare").strip() != "No changes.":
        fail("rollback 0 left changes")
    cli("exit")
    cli.close()
    want(op("show security dataplane consistency"), "(in-sync)")
    say("PASS 1: show version, show configuration <path>, match-policies, load override round trip "
        "with masked secret, load merge, rollback 0")


def private(op):
    """E2E 2 and 3: private candidates merge, and a conflict is refused."""
    a, b = CLI(), CLI()
    want(a("configure private"), "warning: uncommitted changes will be discarded on exit")
    b("configure private")
    want(op("show system status"), "Private configuration sessions: 2\n")
    a("set security zones security-zone dmz-a")
    b("set security zones security-zone dmz-b")
    unwanted(b("show | compare"), "dmz-a")
    a("commit")
    say(b("show | compare"))
    b("commit")
    running = op("show configuration | display set")
    want(running, "security-zone dmz-a", "security-zone dmz-b")
    want(op("show security dataplane consistency"), "(in-sync)")
    say("PASS 2: two private sessions committed different zones; both are running")

    a("set system host-name from-a")
    b("set system host-name from-b")
    a("commit")
    error = b.refused("commit", "conflict", "system host-name: changed here and by another commit",
                      "nothing was committed")
    say("error: " + error)
    want(op("show configuration system"), "host-name from-a;")
    want(b("update"), "update complete; the private change was kept", "system host-name")
    b("commit")
    want(op("show configuration system"), "host-name from-b;")
    say("PASS 3: conflicting private commit refused, running unchanged; update and commit applied it")

    c = CLI()
    c("configure")
    a("set security zones security-zone dmz-c")
    say("error: " + a.refused("commit", "configuration is locked by"))
    c("exit")
    a("commit")
    want(op("show configuration | display set"), "security-zone dmz-c")
    want(c("configure exclusive"), "warning: uncommitted changes will be discarded on exit")
    want(op("show system status"), "(exclusive)")
    c("set system host-name discard-me")
    want(c("exit"), "discarding uncommitted changes")
    c("configure")
    if c("show | compare").strip() != "No changes.":
        fail("configure exclusive left changes in the shared candidate")
    c("exit")
    for cli in (a, b):
        cli("exit")
    for cli in (a, b, c):
        cli.close()
    unwanted(op("show system status"), "Private configuration sessions:")
    say("PASS 3b: private commit refused under the lock; configure exclusive discarded its changes on exit")


def confirmed(op):
    """E2E 4: edits after commit confirmed do not survive the deadline."""
    Flows(4).send("4 before", ["192.0.2.1"])
    cli = CLI()
    cli("configure")
    cli("set security policies from-zone trust to-zone untrust policy allow then deny")
    say(cli("commit confirmed 1"))
    started = time.monotonic()
    cli("set system host-name pending-edit")
    cli("set security zones security-zone pending-zone")
    compare = cli("show | compare")
    want(compare, "--- running, confirmation pending", "pending-edit", "pending-zone")
    status = op("show system status")
    want(status, "Rollback deadline: ", "Candidate: uncommitted changes")
    Flows(4).send("4 pending, policy deny", [], received=0)
    unwanted(op("show configuration | display set"), "pending-edit", "pending-zone")
    while "Rollback deadline: " in op("show system status"):
        if time.monotonic() - started > 90:
            fail("the confirmation did not expire")
        time.sleep(1)
    say("4: rolled back %.0f s after commit confirmed 1" % (time.monotonic() - started))
    Flows(4).send("4 after the deadline", ["192.0.2.1"])
    running = op("show configuration | display set")
    want(running, "policy allow then permit", "set system host-name from-b\n")
    unwanted(running, "pending-edit", "pending-zone")
    if cli("show | compare").strip() != "No changes.":
        fail("edits survived the deadline", cli("show | compare"))
    cli("exit")
    cli.close()
    want(op("show security dataplane consistency"), "(in-sync)")
    say("PASS 4: commit confirmed 1, two further edits, deny in force, rollback at the deadline, edits discarded")


TRACE = ("show security flow trace from-zone trust to-zone untrust protocol udp source 192.0.1.2 "
         "source-port 40000 destination %s destination-port 41000")


def translation(op):
    """E2E 5: the source becomes the address of the output interface."""
    expect_interfaces("5", "192.0.2.1")
    first = Flows(16)
    first.send("5 udp", ["192.0.2.1"])
    tcp("5 tcp", 4, "192.0.2.1")
    Flows(4, PEER2_V6, PEER1_V6).send("5 ipv6 is not translated", [PEER1_V6])
    if sessions_from("192.0.2.1") < 16:
        fail("sessions", ctl("arca-fw", "show", "sessions"))
    nat = op("show security nat")
    say(nat)
    want(nat, "Source NAT interface addresses:", "Packets dropped without an interface address: 0\n")
    if not re.search(r"^host-edge2\s+untrust\s+192\.0\.2\.1$", nat, re.M):
        fail("show security nat", nat)
    trace = op(TRACE % PEER2)
    say(trace)
    want(trace, "Predicted action: permit", "source=192.0.2.1")
    if nat_failures() != 0:
        fail("NAT failures", ctl("arca-fw", "show", "rules"))
    say("PASS 5: 16 UDP flows and 4 TCP connections left from 192.0.2.1 and were answered; IPv6 untranslated")
    return first


def address_change(op, first):
    """E2E 6: a new session takes the address the interface has now."""
    vpp("set", "interface", "ip", "address", "host-edge2", "192.0.2.9/24")
    expect_interfaces("6a second address added", "192.0.2.1")
    Flows(4).send("6a the lowest address stays", ["192.0.2.1"])

    before, events = sessions_from("192.0.2.1"), closed_for_address(op)
    vpp("set", "interface", "ip", "address", "del", "host-edge2", "192.0.2.1/24")
    neighbors()
    expect_interfaces("6b address removed", "192.0.2.9")
    left = sessions_from("192.0.2.1")
    for _ in range(50):
        closed = len(closed_for_address(op) - events)
        if closed >= before:
            break
        time.sleep(.1)
    events = closed_for_address(op)
    say("6b: sessions from 192.0.2.1 before=%d after=%d closed with nat-address-removed=%d" % (before, left, closed))
    if before < 20 or left != 0 or closed != before:
        fail("sessions of the removed address")
    first.send("6b same 5-tuples again", ["192.0.2.9"])
    second = Flows(4)
    second.send("6b new flows", ["192.0.2.9"])

    cli = CLI()
    cli("configure")
    cli("set interfaces host-edge2 unit 0 family inet address 192.0.2.5/24")
    cli("commit")
    expect_interfaces("6c address committed through the CLI", "192.0.2.5")
    Flows(4).send("6c new flows", ["192.0.2.5"])
    first.send("6c established flows keep their address", ["192.0.2.9"])
    if closed_for_address(op) - events:
        fail("adding an address closed sessions")
    want(op(TRACE % PEER2), "source=192.0.2.5")

    sh("ip", "-n", "peer2", "link", "add", "link", "eth0", "name", "eth0.7", "type", "vlan", "id", "7")
    sh("ip", "-n", "peer2", "link", "set", "eth0.7", "up")
    sh("ip", "-n", "peer2", "link", "set", "lo", "up")
    sh("ip", "-n", "peer2", "addr", "add", "198.51.100.2/24", "dev", "eth0.7")
    sh("ip", "-n", "peer2", "addr", "add", "203.0.113.5/32", "dev", "lo")
    sh("ip", "-n", "peer2", "neigh", "replace", "198.51.100.1", "lladdr", VPP_MAC, "nud", "permanent", "dev", "eth0.7")
    cli("set interfaces host-edge2 unit 7 vlan-id 7")
    cli("set interfaces host-edge2 unit 7 family inet address 198.51.100.1/24")
    cli("set security zones security-zone untrust interfaces host-edge2.7")
    cli("set routing-options static route 203.0.113.0/24 next-hop 198.51.100.2")
    cli("commit")
    wait_route("203.0.113.0/24", "198.51.100.2 host-edge2.7")
    vpp("set", "ip", "neighbor", "host-edge2.7", "198.51.100.2", PEER2_MAC, "static")
    expect_interfaces("6d second output interface", "192.0.2.5", "198.51.100.1")
    Flows(4, "203.0.113.5").send("6d route through host-edge2.7", ["198.51.100.1"])
    Flows(4).send("6d route through host-edge2", ["192.0.2.5"])
    want(op(TRACE % "203.0.113.5"), "source=interface")
    nat = op("show security nat")
    say(nat)
    if not re.search(r"^host-edge2\.7\s+untrust\s+198\.51\.100\.1$", nat, re.M):
        fail("show security nat", nat)
    cli("delete routing-options static route 203.0.113.0/24")
    cli("set routing-options static route 203.0.113.0/24 next-hop 192.0.2.2")
    cli("commit")
    cli("exit")
    cli.close()
    wait_route("203.0.113.0/24", "192.0.2.2 host-edge2:")
    Flows(4, "203.0.113.5").send("6d the route moved to host-edge2", ["192.0.2.5"])

    vpp("set", "interface", "state", "host-edge2", "down")
    expect_interfaces("6e link down", "192.0.2.5", "198.51.100.1")
    down = Flows(4)
    down.send("6e link down", [], received=0)
    vpp("set", "interface", "state", "host-edge2", "up")
    neighbors()
    down.send("6e link up, same flows", ["192.0.2.5"])
    first.send("6e link up, established flows", ["192.0.2.9"])
    if closed_for_address(op) - events:
        fail("a link flap closed sessions")
    want(op("show security dataplane consistency"), "(in-sync)")
    say("PASS 6: new sessions follow the address and the output interface; established sessions keep theirs; "
        "a removed address closes its sessions")


def no_address(op):
    """E2E 7: without an address the packet is dropped, not forwarded untranslated."""
    cli = CLI()
    cli("configure")
    cli("delete interfaces host-edge2 unit 0 family inet address 192.0.2.5/24")
    cli("commit")
    expect_interfaces("7a address deleted from the configuration only", "192.0.2.5", "198.51.100.1")
    for address in ("192.0.2.5/24", "192.0.2.9/24"):
        vpp("set", "interface", "ip", "address", "del", "host-edge2", address)
    expect_interfaces("7b no address in VPP", "-", "198.51.100.1")
    nat = op("show security nat")
    say(nat)
    if not re.search(r"^host-edge2\s+untrust\s+none \(packets are dropped\)$", nat, re.M):
        fail("show security nat", nat)
    want(op(TRACE % PEER2), "source=interface")
    Flows(8).send("7b no address and no route", [], received=0)

    # An output interface that has a route and no address of its own.
    want(ctl("create", "loopback", "interface"), "loop0")
    vpp("set", "interface", "state", "loop0", "up")
    vpp("set", "interface", "ip", "address", "loop0", "192.0.2.1/24")
    vpp("set", "interface", "unnumbered", "host-edge2", "use", "loop0")
    vpp("ip", "route", "add", PEER2 + "/32", "via", PEER2, "host-edge2")
    neighbors()
    drops = expect_interfaces("7c unnumbered, routed", "-", "198.51.100.1")
    failures = nat_failures()
    Flows(8).send("7c interface rule without an address", [], received=0)
    now = expect_interfaces("7c after 8 packets", "-", "198.51.100.1")
    say("7c: dropped without an address=%d NAT failures=%d expected 8 and 8" % (now - drops, nat_failures() - failures))
    if now - drops != 8 or nat_failures() - failures != 8:
        fail("drop counters")
    want(op("show security nat"), "Packets dropped without an interface address: %d\n" % now)
    Flows(2, PEER2_V6, PEER1_V6).send("7c ipv6 still forwarded", [PEER1_V6])

    # Control: the same path forwards as soon as the rule names an address.
    sh("ip", "-n", "peer2", "neigh", "replace", "192.0.2.77", "lladdr", VPP_MAC, "nud", "permanent", "dev", "eth0")
    cli("set security nat source rule-set out rule r1 then source-nat address 192.0.2.77")
    unwanted(cli("show configuration | display set"), "source-nat interface")
    cli("commit")
    unwanted(op("show security nat"), "Source NAT interface addresses:")
    Flows(8).send("7d control with source-nat address", ["192.0.2.77"])
    cli("set security nat source rule-set out rule r1 then source-nat interface")
    cli("commit")
    cli("exit")
    cli.close()
    drops = expect_interfaces("7e interface rule again", "-", "198.51.100.1")
    Flows(8).send("7e interface rule without an address", [], received=0)
    now = expect_interfaces("7e after 8 packets", "-", "198.51.100.1")
    if now - drops != 8:
        fail("drop counter", now, drops)

    vpp("ip", "route", "del", PEER2 + "/32", "via", PEER2, "host-edge2")
    vpp("set", "interface", "unnumbered", "del", "host-edge2")
    vpp("set", "interface", "ip", "address", "del", "loop0", "192.0.2.1/24")
    vpp("delete", "loopback", "interface", "intfc", "loop0")
    vpp("set", "interface", "ip", "address", "host-edge2", "192.0.2.1/24")
    neighbors()
    expect_interfaces("7f address restored", "192.0.2.1", "198.51.100.1")
    Flows(8).send("7f address restored", ["192.0.2.1"])
    os.kill(int(os.environ["ARCA_TEST_VPP_PID"]), 0)
    want(op("show security dataplane consistency"), "(in-sync)")
    say("PASS 7: 0 of 16 packets left an interface without an address, 16 counted as dropped; "
        "forwarding resumed with the address, without a restart")


def exercise():
    op = CLI()
    op("configure")
    op("load override", BASE)
    op("commit check")
    op("commit")
    op("exit")
    say(ctl("arca-fw", "show", "datapath").split(" packets=")[0])
    configuration(op)
    private(op)
    confirmed(op)
    address_change(op, translation(op))
    no_address(op)
    op.close()


for host in ("192.0.2.5", "192.0.2.9"):
    sh("ip", "-n", "peer2", "neigh", "replace", host, "lladdr", VPP_MAC, "nud", "permanent", "dev", "eth0")
WIRE = in_namespace("peer2", lambda: socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)))
WIRE.bind(("eth0", 0))
cmd = [sys.argv[1], "-socket", ROOT / "cli-api", "-config", ROOT / "config.json",
       "-state", ROOT / "state.json", "-rescue", ROOT / "rescue.json",
       "-metrics-addr=", "-netconf-addr="]
with subprocess.Popen(cmd) as daemon:
    try:
        for _ in range(100):
            if daemon.poll() is not None:
                fail("daemon terminated")
            if (ROOT / "cli-api").exists():
                break
            time.sleep(.05)
        else:
            fail("daemon readiness timeout")
        exercise()
        if daemon.poll() is not None:
            fail("daemon terminated")
    finally:
        daemon.terminate()
        daemon.wait(timeout=10)
if daemon.returncode != 0:
    fail("daemon shutdown", daemon.returncode)
say("PASS: Junos-style CLI (1-4) and source-nat interface (5-7) against the real daemon, VPP and packets, workers=%s"
    % os.environ.get("VPP_TEST_WORKERS", "0"))
