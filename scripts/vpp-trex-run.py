"""Run a single TRex trial; require sender, receiver and VPP session agreement."""
import argparse
from datetime import datetime, timezone
import re
import shlex
import subprocess

parser = argparse.ArgumentParser()
parser.add_argument("dut")
parser.add_argument("dut_dir")
parser.add_argument("generator")
parser.add_argument("generator_dir")
parser.add_argument("mode", choices=["default", "v2"])
parser.add_argument("--pps", type=int, default=128000)
parser.add_argument("--python", default="python3")
parser.add_argument("--commit", action="store_true")
parser.add_argument("--release-lab", action="store_true", help="bind results to the staged DUT package")
args = parser.parse_args()


def command(host, directory, *argv):
    return ["ssh", "-o", "BatchMode=yes", host,
            "cd "+shlex.quote(directory)+" && sudo -n "+shlex.join(argv)]


commit = f"TREX_COMMIT={int(args.commit)}"
if args.release_lab:
    if not args.commit or args.mode != "v2":
        parser.error("release measurements require --commit and v2")
    subprocess.run(command(args.dut, args.dut_dir, "bash", "-ec",
                           'sha256sum -c SHA256SUMS && cmp arca_fw_plugin.so package/usr/lib/x86_64-linux-gnu/vpp_plugins/arca_fw_plugin.so && cat logs/header'),
                   check=True)
    print(f"LAB START trex-{args.pps} {datetime.now(timezone.utc):%Y-%m-%dT%H:%M:%SZ}", flush=True)
with subprocess.Popen(command(args.dut, args.dut_dir, "env", commit, "bash", "vpp-trex-lab.sh", "dut", args.mode),
                      stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as dut:
    for line in dut.stdout:
        print(line, end="", flush=True)
        if line.strip() == "READY":
            break
    else:
        raise RuntimeError("DUT failed to start")
    result = subprocess.run(command(args.generator, args.generator_dir, "env",
                                    commit, f"TREX_PPS={args.pps}", f"TREX_PYTHON={args.python}",
                                    "bash", "vpp-trex-lab.sh", "generator", "vpp-trex-generator.sh"),
                            timeout=65)
    output, _ = dut.communicate("stats\nstop\n", timeout=15)
    print("\n"+output)
    result.check_returncode()
    expected = 8192+5*args.pps
    policy = "filler1" if args.commit else "probe"
    if args.commit:
        span = re.search(r"^commits=20 start=(\d+) end=(\d+)$", output, re.M)
        if not span or not 8192 < int(span[1]) < int(span[2]) < expected:
            raise RuntimeError("commits did not overlap measured traffic")
    for pattern in (rf"^sessions=8192 packets={expected}$", rf"^RULE trust\|untrust\|{policy} 8192$",
                    rf"^host-(ens21|edge1) .*rx packets +{expected}$", rf"^host-(ens22|edge2) .*tx packets +{expected}$"):
        if dut.returncode or not re.search(pattern, output, re.M):
            raise RuntimeError(f"DUT accounting mismatch: {pattern}")
    print(f"PASS mode={args.mode} pps={args.pps}")
    if args.release_lab:
        print(f"LAB END trex-{args.pps} {datetime.now(timezone.utc):%Y-%m-%dT%H:%M:%SZ}")
        print(f"LAB PASS trex-{args.pps}")
