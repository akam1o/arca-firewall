"""Observe both VLAN interfaces on both peers, including misdirected frames."""
import ctypes
import select
import socket
import sys
from collections import Counter


def peer(namespace, host, port):
    with open("/run/netns/" + namespace, "rb", buffering=0) as ns:
        if ctypes.CDLL(None, use_errno=True).setns(ns.fileno(), 0):
            raise OSError(ctypes.get_errno(), "setns")
    for tag in ("100", "200"):
        capture = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
        capture.bind(("eth0." + tag, 0))
        captures[capture] = namespace, tag
    sock = socket.socket(family, socket.SOCK_DGRAM)
    sock.bind((host, port))
    return sock


vid, version, service = sys.argv[1:]
family = socket.AF_INET if version == "4" else socket.AF_INET6
prefix = f"10.{vid}.0." if version == "4" else f"2001:db8:{vid}::"
src, dst = prefix + "1", prefix + "2"
captures = {}
rx = peer("peer2", dst, int(service))
tx = peer("peer1", src, 42000)
request = f"vlan-{vid}-{version}-{service}-request".encode()
reply = request + b"-reply"
if tx.sendto(request, (dst, int(service))) != len(request):
    raise RuntimeError("short send")
received = replies = leaked = 0
seen = Counter()
while True:
    ready = select.select([rx, tx, *captures], [], [], 0.25)[0]
    if not ready:
        break
    for sock in ready:
        if sock in captures:
            frame = sock.recv(65535)
            namespace, tag = captures[sock]
            if request not in frame:
                continue
            if tag != vid:
                leaked += 1
            else:
                seen[namespace, reply in frame] += 1
            continue
        data, addr = sock.recvfrom(2048)
        if sock is rx and data == request and addr[:2] == (src, 42000):
            received += 1
            rx.sendto(reply, addr)
        elif sock is tx and data == reply and addr[:2] == (dst, int(service)):
            replies += 1
        else:
            raise RuntimeError((data, addr))
# Positive controls: a silent capture socket must not pass as isolation.
expected = Counter({("peer1", False): 1})
if received:
    expected.update([("peer2", False), ("peer2", True), ("peer1", True)])
if seen != expected:
    raise RuntimeError(("capture mismatch", seen, expected))
print(f"received={received} leaked={leaked} replies={replies}")
