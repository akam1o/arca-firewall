"""Evaluate a fresh development report against main CI before signing."""
import json
import re
import subprocess
import sys
from pathlib import Path

REQUIRED = set("""go-test go-vet gofmt-check cross-build-linux-amd64
terraform-provider-tests ansible-py-compile license-review sbom-generate
shell-syntax git-diff-check cli-consistency""".split())


def eligible(report, run, version, sha):
    env = report["environment"]
    checks = [c for c in report["checks"] if c["mandatory"]]
    jobs = run["jobs"]
    return bool(
        re.fullmatch(r"0\.49\.[3-6]", version)
        and report["version"] == version and report["profile"] == "development"
        and report["checks_passed"] is True and not report["blocking"]
        and env["git_dirty"] is False and re.fullmatch("[0-9a-f]{7,40}", env["git_commit"])
        and sha.startswith(env["git_commit"]) and run["headSha"] == sha
        and REQUIRED <= {c["name"] for c in checks}
        and all(c["status"] == "PASS" for c in checks)
        and run["conclusion"] == "success"
        and {"go", "vpp (bookworm)", "vpp (trixie)"} <= {j["name"] for j in jobs}
        and all(j["conclusion"] == "success" for j in jobs)
    )


def gh(*args):
    return json.loads(subprocess.check_output(["gh", "run", *args]))


def main(directory, version):
    path = Path(directory) / "validation-report.json"
    report = json.loads(path.read_text())
    sha = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    runs = gh("list", "--workflow", "validation.yml", "--branch", "main",
              "--event", "push", "--commit", sha, "--limit", "1", "--json", "databaseId")
    if not runs:
        sys.exit("No matching main Validation run")
    run = gh("view", str(runs[0]["databaseId"]), "--json", "headSha,conclusion,jobs,url")
    if not eligible(report, run, version, sha):
        sys.exit("Release blocked: unsupported version or incomplete validation")
    report.update(profile="release", release_ready=True, ci_url=run["url"],
                  ci_jobs={j["name"]: j["conclusion"] for j in run["jobs"]})
    path.write_text(json.dumps(report, indent=2) + "\n")
    md = path.with_suffix(".md")
    md.write_text(md.read_text().replace("NOT READY (development checks only)",
                  "READY (interim release profile)") + f"\n[CI evidence]({run['url']})\n")
    print("release_ready=true", version, sha, run["url"])


if __name__ == "__main__":
    main(*sys.argv[1:])
