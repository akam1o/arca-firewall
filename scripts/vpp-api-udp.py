"""One UDP datagram between two disposable namespaces. Keep both sockets open."""
import ctypes
import os
import select
import socket
import struct
import sys
import time


def endpoint(namespace, host, port):
    with open("/run/netns/" + namespace, "rb", buffering=0) as ns:
        if ctypes.CDLL(None, use_errno=True).setns(ns.fileno(), 0) != 0:
            raise OSError(ctypes.get_errno(), "setns")
    sock = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((host, port))
    return sock


src, dst, port, label = sys.argv[1:5]
translated = (sys.argv[5], int(sys.argv[6])) if len(sys.argv) >= 7 else None
public = (sys.argv[7], int(sys.argv[8])) if len(sys.argv) >= 9 else (dst, int(port))
rx = endpoint("peer2", dst, int(port))
pcap = os.environ.get("ARCA_TEST_EVE_PCAP")
if pcap:
    capture = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    capture.bind(("eth0", 0))
    capture.settimeout(1)
tx = endpoint("peer1", src, int(sys.argv[9]) if len(sys.argv) == 10 else 42000)
payload = label.encode()
if tx.sendto(payload, public) != len(payload):
    raise RuntimeError("short UDP send")
count = 0
while select.select([rx], [], [], 0.25)[0]:
    data, peer = rx.recvfrom(2048)
    # Port 0 stands for any port a source NAT without a port range may choose.
    host, source_port = translated or (src, 42000)
    if data != payload or peer[0] != host or (peer[1] != source_port if source_port else peer[1] < 1024):
        raise RuntimeError((data, peer))
    if pcap:
        frame = capture.recv(65535)
        if payload not in frame:
            raise RuntimeError("unexpected capture")
        with open(pcap, "xb") as output:
            output.write(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
            output.write(struct.pack("<IIII", int(time.time()), 0, len(frame), len(frame)))
            output.write(frame)
    if translated:
        rx.sendto(b"reply", peer)
        tx.settimeout(0.25)
        if tx.recvfrom(2048) != (b"reply", public):
            raise RuntimeError("invalid reverse NAT")
        if select.select([tx], [], [], 0.25)[0]:
            raise RuntimeError("duplicate reply")
    count += 1
print(count)
