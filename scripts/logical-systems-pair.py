"""Logical systems on an HA pair: two isolated VPP processes and real packets.

Runs only inside vpp-api-traffic.sh's private namespaces (VPP_TEST_PAIR=1
VPP_TEST_LSYS_PAIR=1). Both nodes load the same hand-written directives. Each
step prints what it sent, what arrived and the counters of both nodes, and
stops at the first mismatch.
"""
import ctypes
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request

if os.environ.get("ARCA_PRIVATE_PID") != "1" or os.getppid() != 1:
    sys.exit("requires isolated VPP lab")
ROOT = Path(sys.argv[1])
NODES = {"a": ROOT, "b": ROOT / "b"}
TEST_BINARY = sys.argv[2]
SRC, DST = "192.0.1.2", ("192.0.2.2", 41000)
MAXIMUM = 4
CONF = """FLOW 1000 3600 30 300 30
IFACE host-edge1 LS1.trust
IFACE host-edge2 LS1.untrust
LSYS root 0 0
LSYS LS1 %d 0
LSYS LS2 0 0
ZONE_LSYS LS1.trust LS1
ZONE_LSYS LS1.untrust LS1
RULE LS1.trust LS1.untrust LS1.trust|LS1.untrust|p permit udp 41000 any any
"""
NEXT_LABEL = [0]


def fail(*what):
    raise RuntimeError(what)


def say(text):
    print(text, flush=True)


def ctl(node, *args):
    return subprocess.check_output(["vppctl", "-s", NODES[node] / "cli.sock", "arca-fw", *args],
                                   text=True, timeout=3).strip()


def apply(node, *args):
    out = ctl(node, *args)
    if out != "OK":
        fail(node, args, out)


def rows(node, kind, what="rules"):
    return [line.split() for line in ctl(node, "show", what).splitlines() if line.startswith(kind + " ")]


def systems(node):
    """system -> [sessions, maximum, reserved, drops at the maximum, drops full or reserved, drops between systems]."""
    return {r[1]: [int(v) for v in r[2:8]] for r in rows(node, "LSYS")}


def packets(node):
    """Source port of each session of a node -> the packets it forwarded."""
    return {int(r[3]): int(r[12]) for r in rows(node, "SESSION", "sessions")}


def expect(step, a, b):
    """Check the counters of LS1 on both nodes, and that every session of a node is listed in LS1."""
    got = {node: systems(node) for node in NODES}
    say("HA_LSYS %s: a=%s b=%s" % (step, got["a"], got["b"]))
    for node, ls1 in (("a", a), ("b", b)):
        want = {"root": [0] * 6, "LS1": ls1, "LS2": [0] * 6}
        if got[node] != want:
            fail(step, "unexpected counters on " + node, got[node], want)
        owners = [r[10].split(".")[0] for r in rows(node, "SESSION", "sessions")]
        total = int(rows(node, "STATS")[0][4])
        if owners != ["LS1"] * ls1[0] or total != ls1[0]:
            fail(step, "the sessions of %s differ from its counters" % node, owners, total)


def endpoint(namespace, host, port):
    with open("/run/netns/" + namespace, "rb") as ns:
        if ctypes.CDLL(None, use_errno=True).setns(ns.fileno(), 0):
            raise OSError(ctypes.get_errno(), "setns")
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((host, port))
    sock.settimeout(.2)
    return sock


with open("/proc/self/ns/net", "rb") as original:
    TX = [endpoint("peer1", SRC, 42000 + i) for i in range(8)]
    RX = endpoint("peer2", *DST)
    if ctypes.CDLL(None, use_errno=True).setns(original.fileno(), 0):
        raise OSError(ctypes.get_errno(), "restore netns")


def send(step, flows, received, through=None):
    """One datagram on each flow and a reply to each that arrives; through: the node that forwards."""
    NEXT_LABEL[0] += 1
    before = {node: packets(node) for node in NODES}
    got = []
    for i in flows:
        payload = b"pair-%d-%d;" % (NEXT_LABEL[0], i)
        TX[i].sendto(payload, DST)
        try:
            data, peer = RX.recvfrom(64)
        except socket.timeout:
            continue
        if (data, peer) != (payload, (SRC, 42000 + i)):
            fail(step, "unexpected datagram", data, peer)
        RX.sendto(payload, peer)
        if TX[i].recvfrom(64) != (payload, DST):
            fail(step, "unexpected reply")
        got.append(i)
    say("HA_LSYS %s: sent=%d received=%d replies=%d expected=%d through=%s"
        % (step, len(flows), len(got), len(got), len(received), through or "none"))
    if got != list(received):
        fail(step, "unexpected delivery", got, list(received))
    for node in NODES:
        after = packets(node)
        for i in got:
            port = 42000 + i
            # The forwarding node counts the datagram and its reply. The other
            # node sees both on the shared links and counts neither.
            if node == through:
                moved = after.get(port) != before[node].get(port, 0) + 2
            else:
                moved = port in before[node] and after.get(port) != before[node][port]
            if through and moved:
                fail(step, "packets of flow %d on %s" % (i, node), before[node].get(port), after.get(port))


def snapshot(source):
    path = ROOT / "snapshot"
    path.write_text(ctl(source, "export", "sessions") + "\n")
    return path


def line_of(node, flow):
    """The SYNC line of a flow in the export of a node."""
    found = [line for line in ctl(node, "export", "sessions").splitlines()
             if line.startswith("SYNC udp %s %d " % (SRC, 42000 + flow))]
    if len(found) != 1:
        fail("no session of flow", flow, node)
    return found[0]


def delta(text):
    path = ROOT / "delta"
    path.write_text(text)
    return path


def binary_api(step, node, text, sessions):
    """Send a session delta through the Binary API socket of a node with the generated bindings."""
    env = dict(os.environ, ARCA_TEST_ISOLATED_LSYS_DIR=str(NODES[node]), ARCA_TEST_LSYS_DELTA=str(delta(text)))
    out = subprocess.run([TEST_BINARY, "-test.v", "-test.timeout=20s", "-test.run=^TestVPPLogicalSystemDeltaLive$"],
                         env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT).stdout
    want = "binary API delta rows=%d sessions=%d->%d" % (text.count("\n"), sessions[0], sessions[1])
    if "--- PASS: TestVPPLogicalSystemDeltaLive " not in out or want not in out:
        fail("binary API delta", want, out)
    say("HA_LSYS H3 binary API %s: rows=%d sessions=%d->%d" % (step, text.count("\n"), *sessions))


def handoff(step, old, new, established):
    """Fence the old node, check that nothing is forwarded, then let the new node forward."""
    apply(old, "lease", "0")
    send(step + " both fenced", established[:1], [])
    apply(new, "lease", "120")
    send(step + " established", established, established, through=new)


def load(maximum=MAXIMUM):
    path = ROOT / "lsys-pair.conf"
    path.write_text(CONF % maximum)
    for node in NODES:
        apply(node, "lease", "0")
        apply(node, "clear", "sessions")
        apply(node, "load", path)
    return path


def manual():
    load()
    # H1. The active node admits sessions into the logical system of their rule.
    apply("a", "lease", "120")
    send("H1 new flows", [0, 1, 2], [0, 1, 2], through="a")
    expect("H1", a=[3, 4, 0, 0, 0, 0], b=[0, 4, 0, 0, 0, 0])
    say("PASS H1: 3 sessions of LS1 on the active node, none on the standby")

    # H2. A snapshot gives the standby the same sessions in the same system,
    # and importing it again does not count them twice.
    apply("b", "import", "sessions", snapshot("a"))
    expect("H2 snapshot", a=[3, 4, 0, 0, 0, 0], b=[3, 4, 0, 0, 0, 0])
    apply("b", "import", "sessions", snapshot("a"))
    expect("H2 snapshot again", a=[3, 4, 0, 0, 0, 0], b=[3, 4, 0, 0, 0, 0])
    say("PASS H2: the standby holds the 3 sessions in LS1 after a snapshot and after a second one")

    # H3. A delta adds and removes one session on the standby: as the text
    # that the HA manager writes, then through the Binary API.
    send("H3 one more flow", [3], [3], through="a")
    upsert, remove = line_of("a", 3) + "\n", "DEL udp %s %d %s %d 0\n" % (SRC, 42003, *DST)
    apply("b", "sync", "sessions", delta(upsert))
    expect("H3 delta", a=[4, 4, 0, 0, 0, 0], b=[4, 4, 0, 0, 0, 0])
    apply("b", "sync", "sessions", delta(upsert))
    expect("H3 delta again", a=[4, 4, 0, 0, 0, 0], b=[4, 4, 0, 0, 0, 0])
    apply("b", "sync", "sessions", delta(remove))
    expect("H3 delta removed", a=[4, 4, 0, 0, 0, 0], b=[3, 4, 0, 0, 0, 0])
    binary_api("add", "b", upsert, (3, 4))
    binary_api("repeat", "b", upsert, (4, 4))
    expect("H3 binary API", a=[4, 4, 0, 0, 0, 0], b=[4, 4, 0, 0, 0, 0])
    binary_api("remove", "b", remove, (4, 3))
    expect("H3 binary API removed", a=[4, 4, 0, 0, 0, 0], b=[3, 4, 0, 0, 0, 0])
    binary_api("add again", "b", upsert, (3, 4))
    expect("H3", a=[4, 4, 0, 0, 0, 0], b=[4, 4, 0, 0, 0, 0])
    say("PASS H3: a session delta added, repeated and removed one session of LS1 on the standby, "
        "as text and through the Binary API")

    # H4. After the handoff the new active node forwards the synchronized
    # sessions and holds LS1 to its maximum, which they fill.
    handoff("H4", "a", "b", [0, 1, 2, 3])
    send("H4 new flows over the maximum", [4, 5], [], through="b")
    expect("H4", a=[4, 4, 0, 0, 0, 0], b=[4, 4, 0, 2, 0, 0])
    say("PASS H4: the standby took over 4 sessions of LS1 and refused 2 new flows at maximum 4")

    # H5. A session that ends on the new active node frees a place in LS1.
    apply("b", "sync", "sessions", delta(remove))
    expect("H5 one session removed", a=[4, 4, 0, 0, 0, 0], b=[3, 4, 0, 2, 0, 0])
    send("H5 new flows", [4, 5], [4], through="b")
    expect("H5", a=[4, 4, 0, 0, 0, 0], b=[4, 4, 0, 3, 0, 0])
    say("PASS H5: one session less admitted one new flow and refused the next")

    # H6. Back to the first node, which learns the sessions from a snapshot.
    # The drop counters are those of each node.
    apply("a", "import", "sessions", snapshot("b"))
    expect("H6 snapshot", a=[4, 4, 0, 0, 0, 0], b=[4, 4, 0, 3, 0, 0])
    handoff("H6", "b", "a", [0, 1, 2, 4])
    send("H6 new flow over the maximum", [3], [], through="a")
    expect("H6", a=[4, 4, 0, 1, 0, 0], b=[4, 4, 0, 3, 0, 0])
    say("PASS H6: the first node took the 4 sessions back and refused 1 new flow; each node kept its own drop counter")

    # H7. A standby whose LS1 has a lower maximum still takes every
    # synchronized session; the maximum applies to new sessions.
    path = ROOT / "lsys-pair.conf"
    path.write_text(CONF % 2)
    apply("b", "update", path)
    expect("H7 maximum 2 on the standby", a=[4, 4, 0, 1, 0, 0], b=[4, 2, 0, 3, 0, 0])
    apply("b", "import", "sessions", snapshot("a"))
    expect("H7 snapshot", a=[4, 4, 0, 1, 0, 0], b=[4, 2, 0, 3, 0, 0])
    handoff("H7", "a", "b", [0, 1, 2, 4])
    send("H7 new flow over the maximum", [3], [], through="b")
    expect("H7", a=[4, 4, 0, 1, 0, 0], b=[4, 2, 0, 4, 0, 0])
    say("PASS H7: a standby with maximum 2 took over 4 synchronized sessions and refused 1 new flow")


def automatic():
    """H8. The HA managers and the witness synchronize the sessions and elect the standby."""
    load()
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    token = secrets.token_hex(16)
    auth = {"Authorization": "Bearer " + token}
    children = []

    def status(path):
        request = urllib.request.Request("http://127.0.0.1:" + path, headers=auth)
        with urllib.request.urlopen(request, timeout=.5) as response:
            return json.load(response)

    def until(check):
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            try:
                if check():
                    return
            except urllib.error.URLError:
                pass
            time.sleep(.05)
        fail("HA transition timed out")

    try:
        children.append(subprocess.Popen([os.environ["VPP_TEST_WITNESS"], "-listen", "127.0.0.1:9500"],
                                         env=dict(os.environ, ARCA_WITNESS_TOKEN=token)))
        until(lambda: "holder" in status("9500/lease/status"))
        for name, role, port, peer_port in (("a", "active", "9501", "9502"), ("b", "standby", "9502", "9501")):
            env = dict(os.environ, ARCA_PAIR_CLI=str(NODES[name] / "cli.sock"), ARCA_PAIR_ID=name,
                       ARCA_PAIR_ROLE=role, ARCA_PAIR_ADDR="127.0.0.1:" + port,
                       ARCA_PAIR_PEER="http://127.0.0.1:" + peer_port, ARCA_PAIR_TOKEN=token)
            children.append(subprocess.Popen([os.environ["VPP_TEST_HA"], "-test.run=^TestPairManagerLive$", "-test.v"],
                                             env=env))
        until(lambda: status("9500/lease/status")["holder"] == "a" and
              status("9501/ha/status")["active"] and not status("9502/ha/status")["active"])
        send("H8 new flows", [0, 1, 2], [0, 1, 2], through="a")
        until(lambda: systems("b")["LS1"][0] == 3)
        send("H8 one more flow", [3], [3], through="a")
        until(lambda: systems("b")["LS1"][0] == 4 and
              all(status(port + "/ha/status")["sync"] == "current" for port in ("9501", "9502")))
        expect("H8 synchronized by the managers", a=[4, 4, 0, 0, 0, 0], b=[4, 4, 0, 0, 0, 0])
        start = time.monotonic()
        children[1].kill()
        children[1].wait()
        time.sleep(3.3)
        send("H8 active manager killed, both fenced", [0], [])
        until(lambda: status("9500/lease/status")["holder"] == "b" and status("9502/ha/status")["active"])
        send("H8 established", [0, 1, 2, 3], [0, 1, 2, 3], through="b")
        elapsed = time.monotonic() - start
        send("H8 new flows over the maximum", [4, 5], [], through="b")
        expect("H8", a=[4, 4, 0, 0, 0, 0], b=[4, 4, 0, 2, 0, 0])
        if elapsed >= 8:
            fail("H8 election took", elapsed)
        say("HA_LSYS H8 election a->b fenced=1 elapsed_ms=%.3f" % (elapsed * 1000))
        say("PASS H8: the HA managers synchronized 4 sessions of LS1; after the election the standby "
            "forwarded them and refused 2 new flows at maximum 4")
    finally:
        for proc in reversed(children):
            proc.kill()
            proc.wait()


manual()
automatic()
say("PASS: logical systems on an HA pair against two plugin processes, the HA managers and packets")
