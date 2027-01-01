import runpy
from pathlib import Path

gate = runpy.run_path(str(Path(__file__).with_name("release-gate.py")))
sha = "a" * 40
checks = [dict(name=n, mandatory=True, status="PASS") for n in gate["REQUIRED"]]
jobs = [dict(name=n, conclusion="success") for n in ("go", "vpp (bookworm)", "vpp (trixie)")]
run = dict(headSha=sha, conclusion="success", jobs=jobs)
report = dict(environment=dict(git_dirty=False, git_commit=sha[:7]), checks=checks,
              blocking=[], checks_passed=True, profile="development")
for patch in range(2, 8):
    version = report["version"] = f"0.49.{patch}"
    assert gate["eligible"](report, run, version, sha) == (3 <= patch <= 6)
version = report["version"] = "0.49.3"
for change in [dict(headSha="b"*40), dict(jobs=jobs[:-1]), dict(conclusion="failure"),
               dict(jobs=jobs + [dict(name="extra", conclusion="skipped")])]:
    assert not gate["eligible"](report, {**run, **change}, version, sha)
for rows in [checks[:-1], checks + [dict(name="extra", mandatory=True, status="SKIP")]]:
    assert not gate["eligible"]({**report, "checks": rows}, run, version, sha)
print("PASS: interim release criteria and fail-closed cases")
