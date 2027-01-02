"""Run go test -json and judge each test: a FAIL or an undeclared SKIP fails the run."""
import argparse
import json
from pathlib import Path
import subprocess
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).parent))
from validation_profiles import expected_skips  # noqa: E402

parser = argparse.ArgumentParser(usage="%(prog)s --profile P --summary FILE [--go GO] [--dir DIR] -- <go test arguments>")
parser.add_argument("--profile", required=True)
parser.add_argument("--summary", required=True, type=Path)
parser.add_argument("--go", default="go")
parser.add_argument("--dir", default=".")
parser.add_argument("arguments", nargs="+")
args = parser.parse_args()
expected = expected_skips(args.profile)

command = [args.go, "test", "-json", *args.arguments]
results, output, packages = {}, {}, set()
with subprocess.Popen(command, cwd=args.dir, stdout=subprocess.PIPE, text=True) as proc:
    for line in proc.stdout:
        try:
            event = json.loads(line)
        except ValueError:
            event = None
        if not isinstance(event, dict):
            print(line, end="")
            continue
        action, test = event.get("Action"), event.get("Test")
        name = f"{event.get('Package')}.{test}"
        if action in ("output", "build-output"):
            if test:
                output.setdefault(name, []).append(event.get("Output", ""))
            else:
                print(event.get("Output", ""), end="")
        elif test and action in ("pass", "fail", "skip"):
            packages.add(event.get("Package"))
            results[name] = action
            if action == "fail":
                print("".join(output.get(name, [])), end="")
            output.pop(name, None)
code = proc.returncode

failed = sorted(name for name, action in results.items() if action == "fail")
skipped = sorted(name for name, action in results.items() if action == "skip")
passed = sum(action == "pass" for action in results.values())
unexpected = sorted(set(skipped) - expected)
# A declared skip whose package ran without that test names a test that no longer exists.
stale = sorted(name for name in expected - set(results)
               if any(name.startswith(package + ".") for package in packages))
problems = []
if code:
    problems.append(f"go test exit code {code}")
if failed:
    problems.append("FAIL: " + ", ".join(failed))
if unexpected:
    problems.append("unexpected SKIP: " + ", ".join(unexpected))
if stale:
    problems.append("declared skip names no test: " + ", ".join(stale))
if not passed:
    problems.append("no test passed")
summary = dict(command=" ".join(command), profile=args.profile, **{"pass": passed}, fail=len(failed),
               skip=len(skipped), failed=failed, skipped=skipped, unexpected_skips=unexpected,
               reason="; ".join(problems))
args.summary.parent.mkdir(parents=True, exist_ok=True)
args.summary.write_text(json.dumps(summary, indent=2) + "\n")
for name in skipped:
    print(("SKIP (unexpected) " if name in unexpected else "SKIP (declared) ") + name)
print(f"go tests: pass={passed} fail={len(failed)} skip={len(skipped)} unexpected_skip={len(unexpected)}")
if problems:
    sys.exit("go tests: " + summary["reason"])
