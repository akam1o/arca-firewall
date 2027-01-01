"""Finite 64-byte L2 UDP bursts over a dedicated two-port TRex STL lab."""
import os
import time
from trex.stl.api import (Ether, IP, UDP, STLClient, STLPktBuilder, STLStream,
                          STLTXSingleBurst, STLVM)


def send(client, pps, count):
    vm = STLVM()
    vm.var(name="source", min_value=20000, max_value=28191, size=2, op="inc")
    vm.write(fv_name="source", pkt_offset="UDP.sport")
    pkt = (Ether(src="02:49:02:00:01:02", dst="02:49:02:00:01:01") /
           IP(src="192.0.1.2", dst="192.0.2.2") /
           UDP(sport=20000, dport=10001 if os.environ.get("TREX_COMMIT") == "1" else 41000,
               chksum=0) / (b"A"*18))
    stream = STLStream(packet=STLPktBuilder(pkt=pkt, vm=vm),
                       mode=STLTXSingleBurst(pps=pps, total_pkts=count))
    client.remove_all_streams(ports=[0])
    client.add_streams(stream, ports=[0])
    client.clear_stats()
    start = time.monotonic()
    client.start(ports=[0])
    client.wait_on_traffic(ports=[0], timeout=15, rx_delay_ms=0)
    elapsed = time.monotonic()-start
    time.sleep(.5)
    stats = client.get_stats()
    tx, rx = stats[0]["opackets"], stats[1]["ipackets"]
    print(f"target={pps} tx={tx} rx={rx} missing={tx-rx} elapsed={elapsed:.4f} "
          f"pps={tx/elapsed:.1f} oerrors={stats[0]['oerrors']} ierrors={stats[1]['ierrors']}", flush=True)
    return (tx == rx == count and tx/elapsed >= .95*pps
            and not stats[0]["oerrors"] and not stats[1]["ierrors"])


rate = int(os.environ.get("TREX_PPS", "128000"))
if not 16000 <= rate <= 512000:
    raise ValueError("TREX_PPS outside lab range")
client = STLClient()
for attempt in range(20):
    try:
        client.connect()
        break
    except Exception:
        if attempt == 19:
            raise
        time.sleep(.25)
try:
    client.reset(ports=[0, 1])
    if not send(client, 8192, 8192):
        raise RuntimeError("warmup failed")
    if not send(client, rate, rate*5):
        raise RuntimeError("delivery or offered load failed")
finally:
    client.disconnect()
