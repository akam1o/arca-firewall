"""Exercise all 8,192 routed UDP sessions during the isolated commit test."""
import ctypes
import os
import resource
import selectors
import socket
import struct
import sys
import time


def enter(peer):
    with open(f"/run/netns/peer{peer}", "rb") as ns:
        if ctypes.CDLL(None, use_errno=True).setns(ns.fileno(), 0):
            raise OSError(ctypes.get_errno(), "setns")


def bind(host, port):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((host, port))
    sock.setblocking(False)
    return sock


if os.environ.get("ARCA_TEST_TRAFFIC_DIR") != "/run/arca-traffic":
    raise RuntimeError("requires isolated VPP traffic lab")
soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
resource.setrlimit(resource.RLIMIT_NOFILE, (max(soft, 10000), hard))
poll = selectors.DefaultSelector()
enter(2)
destinations = []
for i in range(509):
    rx = bind("192.0.2.2", 10001+i)
    destinations.append(rx.getsockname())
    poll.register(rx, selectors.EVENT_READ, i)
enter(1)
senders = [bind("192.0.1.2", 20000+i) for i in range(8192)]


def run(warmup):
    batch = 16 if warmup else int(os.environ.get("VPP_TEST_BATCH", "16"))
    if not 16 <= batch <= 256:
        raise ValueError("VPP_TEST_BATCH must be 16..256 packets/ms")
    sent = []
    received = {}
    start = deadline = time.monotonic_ns()
    end = None
    while True:
        now = time.monotonic_ns()
        if now - start > 45_000_000_000:
            raise RuntimeError("traffic deadline exceeded")
        if end is None and now >= deadline:
            for _ in range(batch):
                seq = len(sent)
                flow = seq % len(senders)
                payload = struct.pack("!II", warmup, seq)
                sent.append(time.monotonic_ns())
                if senders[flow].sendto(payload, destinations[flow % 509]) != len(payload):
                    raise RuntimeError("short UDP send")
            deadline += 1_000_000
            if warmup and len(sent) == len(senders):
                end = time.monotonic_ns()
        # Keep reading after completion so late duplicates also fail the run.
        if end and ((len(received) == len(sent) and now-end >= 50_000_000)
                    or now-end > 1_000_000_000):
            break
        wait = .01 if end else max(0, (deadline-time.monotonic_ns())/1e9)
        for key, _ in poll.select(wait):
            if key.fileobj is sys.stdin:
                if sys.stdin.readline().strip() != "stop":
                    raise RuntimeError("missing stop")
                poll.unregister(sys.stdin)
                end = time.monotonic_ns()
                continue
            while True:
                try:
                    payload, addr = key.fileobj.recvfrom(64)
                except BlockingIOError:
                    break
                phase, seq = struct.unpack("!II", payload)
                flow = seq % len(senders)
                if (phase != warmup or seq >= len(sent) or seq in received or
                        key.data != flow % 509 or addr != ("192.0.1.2", 20000+flow)):
                    raise RuntimeError(("unexpected datagram", phase, seq, addr, key.data))
                received[seq] = (time.monotonic_ns()-sent[seq])/1000
    elapsed = (end-start)/1e9
    if len(received) != len(sent) or len(sent) < 950*batch*elapsed:
        raise RuntimeError(("loss or insufficient load", len(sent), len(received), elapsed))
    if not warmup:
        if len(sent) < 2*len(senders):
            raise RuntimeError("fewer than two full passes")
        samples = sorted(received.values())
        if os.environ.get("VPP_TEST_RELOAD_TRACE") == "1":
            with open("/run/arca-traffic/slow.tsv", "w") as out:
                for seq, us in received.items():
                    if us > 5000:
                        print(sent[seq], sent[seq]+round(us*1000), file=out)
        print(f"active=8192 sent={len(sent)} received={len(samples)} lost=0 "
              f"pps={len(sent)/elapsed:.1f} p99_us={samples[(99*len(samples)-1)//100]:.1f}")


run(True)
print("READY", flush=True)
if sys.stdin.readline().strip() != "start":
    raise RuntimeError("missing start")
poll.register(sys.stdin, selectors.EVENT_READ)
run(False)
