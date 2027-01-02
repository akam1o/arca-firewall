"""Run a shared endpoint HA trial with three private VM staging directories."""
from contextlib import ExitStack
import secrets
import shlex
import subprocess
import sys
import tempfile


def launch(host, directory, forwards, command, **kwargs):
    return subprocess.Popen(["ssh", "-o", "BatchMode=yes", "-o", "ExitOnForwardFailure=yes",
                             *forwards, host, "cd "+shlex.quote(directory)+" && "+command],
                            text=True, **kwargs)


ah, ad, bh, bd, wh, wd = sys.argv[1:]
# Shared by both managers and the witness for this run only.
token = secrets.token_hex(16)
with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
    forwards = {"hub": [], "a": [], "b": []}

    def connect(client, cd, source, server, sd, target):
        local = f"{tmp}/{server}-{target}"
        forwards[client].extend(["-R", f"{cd}/{source}.sock:{local}"])
        if "-L" not in forwards[server] or f"{local}:{sd}/{target}.sock" not in forwards[server]:
            forwards[server].extend(["-L", f"{local}:{sd}/{target}.sock"])

    for role, directory in (("a", ad), ("b", bd)):
        connect(role, directory, "9500", "hub", wd, "9500")
        for channel in ("control", "frames"):
            connect(role, directory, channel, "hub", wd, role+"-"+channel)
    connect("a", ad, "9502", "b", bd, "9502")
    hub = launch(wh, wd, forwards["hub"],
                 "sudo -n unshare --net --mount --pid --fork --kill-child --mount-proc "
                 "--propagation private bash -ec 'mount -t tmpfs tmpfs /run; "
                 f"ARCA_PRIVATE_PID=1 ARCA_PAIR_TOKEN={token} python3 vpp-shared-pair.py hub; exit 0'",
                 stdout=subprocess.PIPE)
    stack.callback(hub.kill)
    if hub.stdout.readline().strip() != "HUB_READY":
        raise RuntimeError("witness endpoint startup failed")
    nodes = []
    for role, host, directory in (("b", bh, bd), ("a", ah, ad)):
        child = launch(host, directory, forwards[role],
                       f"sudo -n env ETHTOOL=./ethtool VPP_TEST_SHARED_PAIR={role} ARCA_PAIR_TOKEN={token} "
                       "bash vpp-api-traffic.sh arca_fw_plugin.so ./af.test")
        stack.callback(child.kill)
        nodes.append(child)
    result, _ = hub.communicate(timeout=45)
    print(result)
    codes = [p.wait(timeout=20) for p in nodes]
    if hub.returncode or any(codes) or "PASS shared sockets" not in result:
        raise RuntimeError((hub.returncode, codes))
