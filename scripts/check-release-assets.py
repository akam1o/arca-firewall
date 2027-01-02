"""Last check before signing: verify the exact packages and release inventory."""
import hashlib
from pathlib import Path
import sys

sys.dont_write_bytecode = True
from validation_profiles import DEVELOPMENT, LAB, SUITES, check_lab, load_gate, load_logs, read, require  # noqa: E402

root, version, sha = sys.argv[1:4]
root = Path(root)
gate = load_gate(*map(Path, sys.argv[4:5]))
report = read(root / "validation-report.json")
env = report["environment"]
require(report["profile"] == "release" and report["release_ready"] is True and
        report["checks_passed"] is True and report["version"] == version and
        env["git_dirty"] is False and env["git_commit"] == sha, "release identity mismatch")
expected = set(DEVELOPMENT) | {"development-provenance", "go-race", "lab-inventory"}
lab = read(root / "lab-evidence.json")
logs = load_logs(root / "lab-logs.tar.gz")
packages = set()
for osid in SUITES:
    pkg = root / f"arca-firewall_{version}-1.debian{osid}_amd64.deb"
    packages.add(pkg)
    digest = hashlib.sha256(pkg.read_bytes()).hexdigest()
    expected.add("plugin-deb-install-api-debian" + osid)
    for name in LAB:
        expected.add(f"{name}-debian{osid}")
        check_lab(lab[osid], name, sha, version, osid, digest, gate, logs)
require(set(root.glob("*.deb")) == packages, "unexpected package")
for row in report["checks"]:
    require(row["status"] == "PASS" and row["mandatory"] is True and row["name"] in expected,
            "invalid release check")
    expected.remove(row["name"])
require(not expected, "missing release checks")
