"""Destructive release rehearsal on a disposable 4-vCPU Debian lab VM.

Upgrades from the published package of the release named by upgrade_from in
release-gate.json to the candidate in VERSION, measures recovery and TCP, then
downgrades again.
"""
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import shlex
import subprocess
import sys

sys.dont_write_bytecode = True
from validation_profiles import load_gate, release  # noqa: E402

NETNS, LINK, TCP = "freeze", "fw0", "/var/tmp/tcp-baseline"


def remote(host, command):
    return subprocess.check_output(["ssh", host, "set -eu; " + command], text=True).strip()


def dut(command):
    return remote(target, "sudo -n bash -euo pipefail -c " + shlex.quote("cd /var/tmp; " + command))


def stamp(label):
    print(f"LAB {label} freeze {datetime.now(timezone.utc):%Y-%m-%dT%H:%M:%SZ}", flush=True)


def baseline(*args):
    text = dut("bash operational-baseline.sh " + " ".join(args))
    print(text, flush=True)
    if args[0] + ": PASS" not in text or "metrics: ok" not in text:
        raise RuntimeError("missing operational result")


def verify():
    dut("timeout 20 bash -c 'until arcafwctl show system status >/dev/null 2>&1; do sleep .1; done'; "
        "arcafwctl show configuration '|' display json | cmp previous.conf -; vppctl arca-fw show rules | grep '^RULE trust|untrust|bench '")


def tcp(workers):
    cpu = "main-core 1" + (f" workers {workers}" if workers else "")
    dut(f"sed -i 's/^cpu .*/cpu {{ {cpu} }}/' /etc/vpp/startup.conf; systemctl restart vpp")
    verify()
    threads = dut("vppctl show threads")
    queues = dut("vppctl show hardware-interfaces")
    if threads.count("vpp_wk_") != workers or len(re.findall(r"^\s+1\s+.*interrupt", queues, re.M)) != 2:
        raise RuntimeError((threads, queues))
    cmd = f"sudo -n ip netns exec {NETNS} {TCP} "
    addr = " 198.18.51.2:5201"
    remote(client, f"sudo ip -n {NETNS} link set {LINK} gso_max_size 1500")
    remote(client, f"sudo ip -n {NETNS} neigh flush all")
    remote(server, f"sudo ip -n {NETNS} neigh flush all")
    stream = remote(client, cmd + "stream" + addr)
    connections = remote(client, cmd + "connect" + addr)
    with subprocess.Popen(["ssh", client, cmd + "hold" + addr], stdout=subprocess.PIPE, text=True) as p:
        if p.stdout.readline().strip() != "held=200":
            raise RuntimeError("hold missing")
        snapshot = dut("arcafwctl show security dataplane consistency")
        if p.stdout.read().strip() != "verified=200" or p.wait() or "(in-sync)" not in snapshot:
            raise RuntimeError(snapshot)
    active = int(re.search(r"Sessions: (\d+)/", snapshot)[1])
    print(f"TCP workers={workers} {stream} {connections} verified=200 active={active}", flush=True)


_, target, client, server, sha = sys.argv
if not re.fullmatch("[a-f0-9]{40}", sha):
    raise ValueError("invalid commit")
candidate = Path(__file__).parent.with_name("VERSION").read_text().strip()
previous = load_gate()["upgrade_from"]
if release(previous) >= release(candidate):
    raise ValueError("upgrade_from must be an earlier release than VERSION")
osid = dut(". /etc/os-release; echo $VERSION_ID")
version, origin = (f"{v}-1.debian{osid}" for v in (candidate, previous))
dut("test -f allow-freeze; test $(nproc) = 4; "
    "test $(dpkg-query -W -f='${Version}' arca-firewall) = " + shlex.quote(origin) + "; "
    "test $(dpkg-deb -f candidate.deb Version) = " + shlex.quote(version) + "; "
    "test $(dpkg-deb -f previous.deb Version) = " + shlex.quote(origin) + "; "
    "systemctl start vpp arca-firewall-vpp-ifaces arca-firewalld")
print(f"LAB {sha} {candidate} debian{osid} {dut('sha256sum candidate.deb').split()[0]}")
print(f"PREVIOUS {origin} {dut('sha256sum previous.deb').split()[0]}")
print("LAB HOST " + json.dumps(dict(hostname=dut("hostname"), os=dut('. /etc/os-release; echo "$PRETTY_NAME"'),
                                    kernel=dut("uname -r"), vpp=dut("dpkg-query -W -f='${Version}' vpp"))))
stamp("START")
verify()
baseline("upgrade", "candidate.deb")
verify()
dut("arcafwctl restore previous.backup; systemctl restart arca-firewalld")
verify()
print(f"RESTORE v{previous} config=identical policy=loaded")
baseline("candidate")
for count in range(3):
    tcp(count)
baseline("downgrade", "previous.deb")
verify()
dut("systemctl stop arca-firewalld arca-firewall-vpp-ifaces vpp")
stamp("END")
print("LAB PASS freeze")
