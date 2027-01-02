"""Run two isolated VPP labs over SSH. Supply active host, dir, standby host, dir."""
import secrets
import shlex
import subprocess
import sys
import tempfile


# Shared by both managers and the witness for this run only.
token = secrets.token_hex(16)


def run(host, directory, role, forwards, cwd):
    command = (
        f"cd {shlex.quote(directory)} || exit 1\n"
        "set -e\n"
        "args=()\n"
        "if [[ -x ./ethtool ]]; then args+=(ETHTOOL=$PWD/ethtool); fi\n"
        f'sudo -n env "${{args[@]}}" VPP_TEST_REMOTE_PAIR={role} ARCA_PAIR_TOKEN={token} '
        "VPP_TEST_WORKERS=0 VPP_TEST_HA=./ha.test VPP_TEST_WITNESS=./witness "
        "bash vpp-api-traffic.sh arca_fw_plugin.so ./af.test"
    )
    return subprocess.Popen(["ssh", "-o", "BatchMode=yes", "-o", "ExitOnForwardFailure=yes",
                             *forwards, host, "bash -c "+shlex.quote(command)], cwd=cwd)


active, adir, standby, bdir = sys.argv[1:]
with tempfile.TemporaryDirectory() as tmp:
    left, right = [], []
    for port in (9500, 9502, 9503):
        left.extend(["-R", f"{adir}/{port}.sock:{tmp}/{port}.sock"])
        right.extend(["-L", f"{tmp}/{port}.sock:{bdir}/{port}.sock"])
    b = run(standby, bdir, "standby", right, tmp)
    a = run(active, adir, "active", left, tmp)
    try:
        results = a.wait(timeout=45), b.wait(timeout=45)
        if results != (0, 0):
            raise RuntimeError(results)
    finally:
        for child in (a, b):
            child.kill()
            child.wait()
