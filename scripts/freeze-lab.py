"""Destructive v0.50.0 rehearsal on a disposable 4-vCPU Debian lab VM."""
import re
import shlex
import subprocess
import sys


def remote(host, command):
    return subprocess.check_output(["ssh", host, "set -eu; " + command], text=True).strip()


def dut(command):
    return remote(target, "sudo -n bash -euo pipefail -c " + shlex.quote("cd /var/tmp; " + command))


def baseline(*args):
    text = dut("bash operational-baseline.sh " + " ".join(args))
    print(text, flush=True)
    if args[0] + ": PASS" not in text or "metrics: ok" not in text:
        raise RuntimeError("missing operational result")


def verify():
    dut("timeout 20 bash -c 'until arcafwctl show system status >/dev/null 2>&1; do sleep .1; done'; "
        "arcafwctl show configuration | cmp orig480 -; vppctl arca-fw show rules | grep '^RULE trust|untrust|bench '")


def tcp(workers):
    cpu = "main-core 1" + (f" workers {workers}" if workers else "")
    dut(f"sed -i 's/^cpu .*/cpu {{ {cpu} }}/' /etc/vpp/startup.conf; systemctl restart vpp")
    verify()
    threads = dut("vppctl show threads")
    queues = dut("vppctl show hardware-interfaces")
    if threads.count("vpp_wk_") != workers or len(re.findall(r"^\s+1\s+.*interrupt", queues, re.M)) != 2:
        raise RuntimeError((threads, queues))
    cmd = "sudo -n ip netns exec freeze500 /var/tmp/tcp500 "
    addr = " 198.18.51.2:5201"
    remote(client, "sudo ip -n freeze500 link set fw500 gso_max_size 1500")
    remote(client, "sudo ip -n freeze500 neigh flush all")
    remote(server, "sudo ip -n freeze500 neigh flush all")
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
osid = dut(". /etc/os-release; echo $VERSION_ID")
version = "0.50.0-1.debian" + osid
dut("test -f allow-freeze500; test $(nproc) = 4; test $(dpkg-query -W -f='${Version}' arca-firewall) = 0.48.0; "
    "test $(dpkg-deb -f candidate.deb Version) = " + shlex.quote(version) + "; "
    "test $(dpkg-deb -f old500.deb Version) = 0.48.0; systemctl start vpp arca-firewall-vpp-ifaces arca-firewalld")
print(f"LAB {sha} 0.50.0 debian{osid} {dut('sha256sum candidate.deb').split()[0]}")
verify()
baseline("upgrade", "candidate.deb")
verify()
dut("arcafwctl restore from480; systemctl restart arca-firewalld")
verify()
print("RESTORE v0.48.0 config=identical policy=loaded")
baseline("candidate")
for count in range(3):
    tcp(count)
baseline("downgrade", "old500.deb")
verify()
dut("systemctl stop arca-firewalld arca-firewall-vpp-ifaces vpp")
print("LAB PASS freeze")
