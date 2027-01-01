"""Summarize three trials per mode, keeping failed delivery visible."""
from pathlib import Path
import re
import statistics
import sys


def one(pattern, text):
    matches = re.findall(pattern, text, re.M)
    if len(matches) != 1:
        raise ValueError(f"expected one match for {pattern}, got {len(matches)}")
    return matches[0]


def summarize(prefix, rate, mode, commit):
    missing = failures = busy = errors = 0
    averages = []
    for i in range(1, 4):
        path = Path(f"{prefix}-{rate}-{mode}-{i}.log")
        text = path.read_text()
        one(r"^target=8192 tx=8192 rx=8192 missing=0 .* oerrors=0 ierrors=0$", text)
        tx, rx, lost, pps, out_err, in_err = one(
            rf"^target={rate} tx=(\d+) rx=(\d+) missing=(-?\d+) elapsed=\S+ pps=(\S+) oerrors=(\d+) ierrors=(\d+)$", text)
        total = 8192+rate*5
        if int(tx) != rate*5 or int(tx)-int(rx) != int(lost) or float(pps) < rate*.95:
            raise ValueError(f"{path}: offered load or accounting")
        one(rf"^sessions=8192 packets={total}$", text)
        one(rf"^host-\S+ .*rx packets +{total}$", text)
        one(rf"^host-\S+ .*tx packets +{total}$", text)
        policy = "filler1" if commit else "probe"
        one(rf"^RULE trust\|untrust\|{policy} 8192$", text)
        if commit:
            start, end = one(r"^commits=20 start=(\d+) end=(\d+)$", text)
            one(r"^--- PASS: TestCommitTrafficSavedLive .*$", text)
            # A TRex error log can end mid-line before the DUT report.
            times = re.findall(r"commit_ns=(\d+)$", text, re.M)
            if not 8192 < int(start) < int(end) < total or len(times) != 20:
                raise ValueError(f"{path}: missing commit overlap")
            averages.append(statistics.mean(map(int, times))/1e6)
        errors += int(out_err)+int(in_err)
        if int(lost) == int(out_err) == int(in_err) == 0:
            one(rf"^PASS mode={mode} pps={rate}$", text)
        else:
            failures += 1
        missing += int(lost)
        busy += sum(map(int, re.findall(r"(\d+) +host-\S+-tx +tx frame not ready", text)))
    result = f"{mode} {rate} failed={failures}/3 missing={missing}/{15*rate} tx_not_ready={busy} port_errors={errors}"
    if commit:
        result += f" median_commit_ms={statistics.median(averages):.3f}"
    print(result)
    return failures


if __name__ == "__main__":
    steady, updates = sys.argv[1:]
    failed = sum(summarize(prefix, rate, mode, commit)
                 for prefix, commit in ((steady, False), (updates, True))
                 for rate in (128000, 256000) for mode in ("default", "v2"))
    sys.exit(int(failed > 0))
