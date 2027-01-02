"""Pass client/server and relay sockets across the isolated VPP router."""
import ctypes
import os
import socket
import subprocess

if os.getenv("ARCA_PRIVATE_PID") != "1" or os.getppid() != 1:
    raise SystemExit("requires private traffic harness")


def enter(path):
    with open(path, "rb") as ns:
        if ctypes.CDLL(None, use_errno=True).setns(ns.fileno(), 0):
            raise OSError(ctypes.get_errno(), "setns")


sockets = []
for role, peer, port in (("CLIENT", 1, 4068), ("FORWARD", 1, 4067),
                         ("SERVER", 2, 4067), ("RELAY", 2, 5067)):
    enter(f"/run/netns/peer{peer}")
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((f"192.0.{peer}.2", port))
    sockets.append(sock)
    os.environ["DHCP_FD_" + role] = str(sock.fileno())
enter("/proc/1/ns/net")
subprocess.run([os.environ["VPP_TEST_DAEMON"], "-test.v", "-test.timeout=20s",
                "-test.run=^TestDHCPv4EndToEndUDPDirectRelayRenewal$"],
               pass_fds=[s.fileno() for s in sockets], check=True)
out = subprocess.check_output(["vppctl", "-s", "/run/arca-traffic/cli.sock",
                               "arca-fw", "show", "sessions"], text=True)
rows = [line.split() for line in out.splitlines() if line.startswith("SESSION udp ")]
counts = sorted((int(r[3]), int(r[5]), int(r[12])) for r in rows)
if counts != [(4067, 4067, 4), (4068, 4067, 6), (4068, 5067, 4)]:
    raise RuntimeError(out)
print("DHCP VPP direct=6 relay=4 forwarded=4")
