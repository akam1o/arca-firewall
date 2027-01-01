#!/usr/bin/python3
"""Test verdict-command: validate the daemon's JSON and simulate three outcomes."""
import json
import sys
import time

req = json.load(sys.stdin)
family, proto, port = req["family"], req["proto"], req["dst_port"]
src, dst = {4: ("192.0.1.2", "192.0.2.2"), 6: ("2001:db8:1::2", "2001:db8:2::2")}[family]
if req != dict(family=family, proto=proto, src=src, dst=dst, dst_port=port,
               src_port={"udp": 42000, "tcp": 42500}[proto], from_zone="trust",
               to_zone="untrust", rule="trust|untrust|ips"):
    raise ValueError(req)
if port == 41302:
    sys.exit(2)
if port == 41303:
    time.sleep(2)
    print("allow")
    sys.exit(0)
print({41300: "allow", 41301: "drop"}[port])
