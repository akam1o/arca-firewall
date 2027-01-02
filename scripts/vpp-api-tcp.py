"""Check a single Linux TCP connect across the disposable VPP lab."""
import ctypes
import errno
import os
import select
import socket
import struct
import sys
import time


def capture_on(device):
    capture = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    capture.bind((device, 0))
    return capture


def endpoint(namespace, host, port):
    with open("/run/netns/" + namespace, "rb", buffering=0) as ns:
        if ctypes.CDLL(None, use_errno=True).setns(ns.fileno(), 0):
            raise OSError(ctypes.get_errno(), "setns")
    capture = capture_on("eth0." + vlan if vlan else "eth0")
    if vlan:
        observers.append(capture_on("eth0.200" if vlan == "100" else "eth0.100"))
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((host, port))
    return sock, capture


def segments(capture):
    host, port = translated if capture is rx else (src, client_port)
    target, port_dst = (dst, listen_port) if capture is rx else public
    addresses = socket.inet_pton(family, host), socket.inet_pton(family, target)
    while select.select([capture], [], [], 0)[0]:
        frame = capture.recv(65535)
        ip = frame[14:]
        # Linux emits these probes without IPv6 extension headers.
        if family == socket.AF_INET:
            if frame[12:14] != b"\x08\x00" or ip[9] != 6:
                continue
            pair = ip[12:20]
            tcp = ip[(ip[0] & 15) * 4:]
        else:
            if frame[12:14] != b"\x86\xdd" or ip[6] != 6:
                continue
            pair = ip[8:40]
            tcp = ip[40:]
        for reverse in (False, True):
            ports = (port_dst, port) if reverse else (port, port_dst)
            if pair == b"".join(addresses[::-1] if reverse else addresses) and tcp[:4] == struct.pack("!HH", *ports):
                if vlan and capture not in observers:
                    counts[capture] += 1
                yield reverse, tcp[13], *struct.unpack("!II", tcp[4:12])


def count_flags(capture, reset=False):
    return sum(1 for rev, flags, _, _ in segments(capture)
               if rev == (reset and mode == "server")
               and (flags & 4 if reset else flags & 0x16 == 2))


def check_close(capture, first):
    packets = list(segments(capture))
    fins = [(rev, seq) for rev, flags, seq, _ in packets if flags & 1]
    if [rev for rev, _ in fins] != [first, not first] or any(flags & 4 for _, flags, _, _ in packets):
        raise RuntimeError(("expected two FINs without reset", packets))
    final_ack = (fins[-1][1] + 1) & 0xffffffff
    if not any(rev == first and flags & 0x17 == 0x10 and ack == final_ack
               for rev, flags, _, ack in packets):
        raise RuntimeError(("missing final ACK", packets))


vlan = os.environ.get("ARCA_TEST_TCP_VLAN")
observers = []
src, dst, expected, mode = sys.argv[1:5]
client_port = int(sys.argv[5]) if len(sys.argv) > 5 else 42002
translated = (sys.argv[6], int(sys.argv[7])) if len(sys.argv) > 6 else (src, client_port)
listen_port = int(sys.argv[8]) if len(sys.argv) > 8 else 41002
public = (sys.argv[9], int(sys.argv[10])) if len(sys.argv) > 9 else (dst, listen_port)
family = socket.AF_INET6 if ":" in src else socket.AF_INET
server, rx = endpoint("peer2", dst, listen_port)
server.listen()
client, tx = endpoint("peer1", src, client_port)
counts = {tx: 0, rx: 0}
client.setblocking(False)
result = client.connect_ex(public)
if result not in (0, errno.EINPROGRESS):
    raise OSError(result, "connect")
deadline = time.monotonic() + 0.25
accepted = bool(select.select([server], [], [], 0.25)[0])
if accepted:
    conn, peer = server.accept()
    # Port 0 stands for any port a source NAT without a port range may choose.
    if translated[1] == 0 and peer[1] >= 1024:
        translated = (translated[0], peer[1])
    if peer[:2] != translated:
        raise RuntimeError(peer)
    client.settimeout(0.25)
    conn.settimeout(0.25)
    client.sendall(b"a")
    if conn.recv(1) != b"a":
        raise RuntimeError("missing request")
    conn.sendall(b"b")
    if client.recv(1) != b"b":
        raise RuntimeError("missing reply")
    time.sleep(max(0, deadline - time.monotonic()))
observed = count_flags(tx), count_flags(rx), int(accepted)
if observed != (1, int(expected), int(expected)):
    raise RuntimeError((src, "sent SYN, received SYN, accepted", observed, expected))
if accepted and mode == "silent":
    # Only the HA DEL should retire this flow.
    for sock in (client, conn):
        sock.setsockopt(socket.IPPROTO_TCP, getattr(socket, "TCP_REPAIR", 19), 1)
        sock.close()
elif accepted and mode in ("fin-client", "fin-server"):
    reverse = mode == "fin-server"
    first, second = (conn, client) if reverse else (client, conn)
    first.shutdown(socket.SHUT_WR)
    if second.recv(1) != b"":
        raise RuntimeError("expected first EOF")
    second.sendall(b"c")
    if first.recv(1) != b"c":
        raise RuntimeError("missing half-close payload")
    second.shutdown(socket.SHUT_WR)
    if first.recv(1) != b"":
        raise RuntimeError("expected second EOF")
    time.sleep(0.25)
    check_close(tx, reverse)
    check_close(rx, reverse)
    conn.close()
elif accepted:
    sender, receiver, outgoing, incoming = ((client, conn, tx, rx) if mode == "client"
                                            else (conn, client, rx, tx))
    sender.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    sender.close()
    reset = False
    try:
        receiver.recv(1)
    except ConnectionResetError:
        reset = True
    except TimeoutError:
        pass
    time.sleep(0.05)
    result = count_flags(outgoing, True), count_flags(incoming, True), reset
    if not reset:
        receiver.setsockopt(socket.IPPROTO_TCP, getattr(socket, "TCP_REPAIR", 19), 1)
    receiver.close()
    if result != (1, 1, True):
        raise RuntimeError((src, mode, "RST sent, received, ECONNRESET", result))
client.close()
if vlan:
    leaked = sum(1 for observer in observers for _ in segments(observer))
    if leaked or (accepted and counts[tx] != counts[rx]) or (not accepted and (counts[tx], counts[rx]) != (1, 0)):
        raise RuntimeError(("VLAN capture mismatch", vlan, counts[tx], counts[rx], leaked))
    print(f"frames={counts[tx]} leaked={leaked}")
print("sent=1 received=%d accepted=%d" % observed[1:])
