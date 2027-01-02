"""Exercise the real daemon only inside vpp-api-traffic.sh's private namespaces."""
import base64
import html
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request

if os.environ.get("ARCA_PRIVATE_PID") != "1" or os.getppid() != 1:
    sys.exit("requires isolated VPP lab")
root = Path("/run/arca-traffic")
udp = Path(__file__).with_name("vpp-api-udp.py")
cert, key = root / "tls.crt", root / "tls.key"
subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
                "-keyout", key, "-out", cert, "-days", "1"], check=True, stderr=subprocess.PIPE)
(root / "users").write_text("admin:pw\nviewer:pw\n")


def netconf_key(user):
    path = root / ("netconf-" + user)
    subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", path], check=True)
    raw = subprocess.check_output(["openssl", "pkey", "-in", path, "-pubout", "-outform", "DER"])[-32:]
    blob = b"".join(len(part).to_bytes(4, "big") + part for part in (b"ssh-ed25519", raw))
    return 'principals="%s" ssh-ed25519 %s\n' % (user, base64.b64encode(blob).decode())


(root / "netconf_authorized_keys").write_text(netconf_key("admin") + netconf_key("viewer"))
tls = ssl.create_default_context(cafile=str(cert))
cmd = [sys.argv[1], "-socket", root / "cli-api", "-config", root / "config.json",
       "-state", root / "state.json", "-rescue", root / "rescue.json",
       "-metrics-addr=",
       "-netconf-host-key", root / "ssh-key", "-netconf-authorized-keys", root / "netconf_authorized_keys",
       "-web-addr=127.0.0.1:9443", "-web-tls-cert", cert, "-web-tls-key", key, "-web-users", root / "users",
       "-rest-addr=127.0.0.1:9445", "-rest-tls-cert", cert, "-rest-tls-key", key,
       "-rest-users", root / "users", "-grpc-addr=127.0.0.1:9444", "-gnmi-addr=127.0.0.1:9339"]


def rest(data=None, expected=200, user="admin"):
    auth = base64.b64encode((user + ":pw").encode()).decode()
    req = urllib.request.Request("https://127.0.0.1:9445/api/v1/config?include_secrets=true",
                                 data=None if data is None else json.dumps(data).encode(),
                                 method="GET" if data is None else "PUT",
                                 headers={"Authorization": "Basic " + auth, "Content-Type": "application/json"})
    try:
        response = urllib.request.urlopen(req, context=tls, timeout=5)
    except urllib.error.HTTPError as exc:
        response = exc
    with response:
        result = json.load(response)
        if response.status != expected:
            raise RuntimeError((response.status, expected, result))
        return result


def policy_hits():
    rules = subprocess.check_output(["vppctl", "-s", root / "cli.sock", "arca-fw", "show", "rules"], text=True)
    hits = {r[1]: int(r[2]) for r in map(str.split, rules.splitlines()) if r and r[0] == "RULE"}
    return hits["trust|untrust|allow-web"], hits["trust|untrust|deny-dns"]


def probe(label, want):
    # Explicit deny increments the matched rule, not VPP's generic error counter.
    before, fallback = policy_hits()
    count = int(subprocess.check_output([sys.executable, udp, "192.0.1.2", "192.0.2.2", "41000", label], timeout=5))
    after, other = policy_hits()
    print(f"{label}: sent=1 received={count} first_hits={after-before} fallback_hits={other-fallback} expected_rx={want}", flush=True)
    if count != want or other != fallback or (not want and after - before != 1):
        raise RuntimeError("unexpected UDP delivery")


def iac():
    work = root / "iac"
    work.mkdir(mode=0o700)
    for tool in ("terraform", "ansible"):
        before = rest()
        cfg = before["config"]
        cfg["hostname"] = "lab-" + tool
        (work / "config.json").write_text(json.dumps(cfg))
        for attempt in (1, 2):
            output = subprocess.check_output(
                ["bash", Path(__file__).with_name("management-iac.sh"), tool, work,
                 "https://127.0.0.1:9445"], timeout=90, text=True)
            after = rest()
            if after["revision"] != before["revision"] + 1 or after["config"] != cfg:
                raise RuntimeError(f"{tool} unexpected config or revision")
            if tool == "ansible" and json.loads(output)["changed"] != (attempt == 1):
                raise RuntimeError("unexpected Ansible change flag")
            print(f"{tool} apply {attempt}: revision={after['revision']}", flush=True)
        probe(tool, 1)


def exercise(stream, restart):
    def cli(line, content="", operational=False, user="admin"):
        req = dict(line=line, mode="operational" if operational or line in ("backup", "configure") else "configure",
                   author=user, content=content)
        stream.write(json.dumps(req).encode() + b"\n")
        reply = json.loads(stream.readline())
        if not reply["ok"]:
            raise RuntimeError((line, reply["error"]))
        return reply.get("output", "")

    if restart:
        if rest()["hash"] != restart:
            raise RuntimeError("restored hash changed on restart")
        probe("restart", 1)
        return
    commands = """set zone trust
set zone untrust
set interface host-edge1 zone trust
set interface host-edge2 zone untrust
set address-book clients address 192.0.1.0/24
set policy trust untrust allow-web match protocol udp destination-port 41000 source-address-book clients then permit
set policy trust untrust deny-dns then deny
set system rbac enabled true
set system rbac default-role read-only
set system rbac user admin role admin
set system auth api-token matrix-admin token matrix-admin-token-1 role admin
set system auth api-token matrix-viewer token matrix-viewer-token-1 role read-only"""
    cli("configure")
    cli("load override", commands)
    cli("commit check")
    cli("commit")
    cli("exit")
    rows = json.loads(cli("show system capabilities | display json", operational=True))
    auth = base64.b64encode(b"viewer:pw").decode()
    request = urllib.request.Request("https://127.0.0.1:9443/", headers={"Authorization": "Basic " + auth})
    with urllib.request.urlopen(request, context=tls, timeout=10) as response:
        page = response.read().decode()
    for row in rows:
        status = "available" if row["available"] else "unavailable"
        cells = (row["name"], status, str(row["required"]).lower(), row["setting"], row["reason"])
        if "".join(f"<td>{value}</td>" for value in cells) not in html.unescape(page):
            raise RuntimeError(("dashboard mismatch", row))
    if len(rows) != 9 or not any(r["name"] == "firewall" and r["available"] for r in rows):
        raise RuntimeError(rows)
    print("PASS: CLI and viewer dashboard", rows, flush=True)
    cli("configure")
    before = rest()
    for extra, setting, missing in [
        ("set security nat64 prefix 64:ff9b::/96\nset security nat64 pool 203.0.113.10-203.0.113.12\n"
         "set security nat64 inside-interface host-edge1\nset security nat64 outside-interface host-edge2",
         "security nat64", "nat64_plugin.so"),
        ("set routing frr enabled true", "routing frr enabled", "vtysh"),
        ("set suricata enabled true\nset suricata mode inline\nset suricata verdict-command /run/arca-traffic/missing",
         "suricata verdict-command", "evaluator")]:
        cli("load override", commands + "\n" + extra)
        for action in ("commit check", "commit"):
            try:
                cli(action)
            except RuntimeError as exc:
                if setting not in str(exc) or missing not in str(exc):
                    raise
                print("PASS:", exc, flush=True)
            else:
                raise RuntimeError(("unexpected acceptance", setting))
        cli("rollback 0")
    after = rest()
    if (before["hash"], before["revision"]) != (after["hash"], after["revision"]):
        raise RuntimeError("failed validation changed running state")
    cli("commit check")
    cli("exit")
    probe("dependencies", 1)
    health = cli("show security dataplane consistency", operational=True)
    alarms = cli("show system alarms", operational=True)
    if ("(in-sync)" not in health or health.count("ok errors=0") != 3
            or "No active resource alarms" not in alarms):
        raise RuntimeError((health, alarms))
    print(health, alarms, flush=True)
    if os.getenv("VPP_TEST_DRIFT") == "1":
        def report():
            text = cli("show system configuration-drift", operational=True)
            print(text, flush=True)
            if "unknown" in text:
                raise RuntimeError(text)
            return text

        def reject(line, reason, user="admin"):
            try:
                cli(line, operational=True, user=user)
            except RuntimeError as exc:
                if reason in str(exc):
                    return
                raise
            raise RuntimeError("unexpected success: " + line)

        if report().count("in-sync") != 2:
            raise RuntimeError("initial drift")
        vpp = ["vppctl", "-s", root / "cli.sock", "arca-fw", "update"]
        original = Path("/run/arca-firewall/vpp.conf").read_text()
        changed = original.replace("allow-web permit ", "allow-web deny ")
        if original == changed:
            raise RuntimeError("missing permit")
        path = root / "external.conf"
        path.write_text("INVALID\n")
        subprocess.run(vpp + [path], check=False)
        if report().count("in-sync") != 2:
            raise RuntimeError("failed update modified active digest")
        path.write_text(changed)
        subprocess.run(vpp + [path], check=True)
        path.unlink()
        probe("external-deny", 0)
        preview = report()
        if "vpp: drift" not in preview:
            raise RuntimeError(preview)
        confirm = "request system reconcile confirm "
        stale = confirm + preview.split()[-1]
        reject(stale, "permission denied", "viewer")
        table = subprocess.check_output(["nft", "-s", "list", "table", "inet", "arca_fw_local"], text=True)
        edited = table.replace('counter drop comment "arca-input-default-drop"',
                               'counter reject comment "arca-input-default-drop"')
        if edited == table:
            raise RuntimeError(table)
        subprocess.run(["nft", "-f", "-"], input="delete table inet arca_fw_local\n" + edited, text=True, check=True)
        reject(stale, "stale")
        preview = report()
        if "nftables: drift" not in preview or "vpp: drift" not in preview:
            raise RuntimeError(preview)
        print(cli(confirm + preview.split()[-1], operational=True), flush=True)
        if report().count("in-sync") != 2 or rest()["revision"] != before["revision"]:
            raise RuntimeError("verification failed")
        probe("reconciled", 1)
        audit = cli("show system audit limit 30", operational=True)
        for message in ("permission denied", "stale", "verified in-sync"):
            if message not in audit:
                raise RuntimeError(audit)
        print("PASS: same-count drift, viewer denial, stale review, reconcile, audit", flush=True)
        if os.getenv("VPP_TEST_FRR") == "1":
            # Only in a dedicated VM with disposable /etc/frr and /var/log/frr.
            subprocess.run(["install", "-d", "-o", "frr", "-g", "frr", "/run/frr"], check=True)
            daemons = ["zebra", "staticd"]
            if Path("/usr/lib/frr/mgmtd").exists():
                daemons.insert(0, "mgmtd")
            for daemon in daemons:
                subprocess.run(["/usr/lib/frr/" + daemon, "-d"], check=True)
            for _ in range(50):
                if Path("/run/frr/staticd.vty").exists():
                    break
                time.sleep(.1)
            subprocess.run(["vtysh", "-c", "show daemons"], check=True)
            time.sleep(1)
            cli("configure")
            cli("set routing frr enabled true")
            cli("set system hostname " + socket.gethostname())
            cli("set routing-options static route 203.0.113.0/24 next-hop 192.0.2.2")
            cli("commit")
            cli("exit")
            if report().count("in-sync") != 4:
                subprocess.run(["/usr/lib/frr/frr-reload.py", "--test", "/etc/frr/frr.conf"], check=True)
                subprocess.run(["vtysh", "-c", "show running-config"], check=True)
                for log in Path("/var/log/frr").glob("*reload*"):
                    print(log.read_text()[-1400:], flush=True)
                raise RuntimeError("initial FRR mismatch")
            route = "ip route 203.0.113.0/24 "
            subprocess.run(["vtysh", "-c", "configure terminal", "-c", "no " + route + "192.0.2.2",
                            "-c", route + "192.0.2.3"], check=True)
            preview = report()
            if "frr-running: drift" not in preview or "frr-file: in-sync" not in preview:
                raise RuntimeError(preview)
            print(cli(confirm + preview.split()[-1], operational=True), flush=True)
            running = subprocess.check_output(["vtysh", "-c", "show running-config"], text=True)
            if route + "192.0.2.2" not in running or route + "192.0.2.3" in running:
                raise RuntimeError("wrong next hop")
            config = Path("/etc/frr/frr.conf")
            original = config.read_text()
            config.write_text(original.replace(route + "192.0.2.2", route + "192.0.2.3"))
            preview = report()
            if "frr-file: drift" not in preview or "frr-running: in-sync" not in preview:
                raise RuntimeError(preview)
            print(cli(confirm + preview.split()[-1], operational=True), flush=True)
            if config.read_text() != original:
                raise RuntimeError("FRR file not restored")
            cli("configure")
            cli("load override", commands)
            cli("commit")
            cli("exit")
            print("PASS: FRR running next hop restored", flush=True)
    result = subprocess.run([os.environ["VPP_TEST_DAEMON"], "-test.run=^TestManagementMatrix$",
                             "-test.v", "-test.timeout=45s"], timeout=50, text=True, stdout=subprocess.PIPE)
    print(result.stdout, flush=True)
    result.check_returncode()
    if "--- PASS: TestManagementMatrix " not in result.stdout:
        raise RuntimeError("management matrix not executed")
    if os.getenv("ARCA_TEST_IAC") == "1":
        iac()
    else:
        print("SKIP: IaC (set ARCA_TEST_IAC=1)")
    cli("configure")
    backup = cli("backup")
    before = rest()
    deny = dict(format="set", content=commands.replace("then permit", "then deny"))
    rest(deny, 403, "viewer")
    rest(deny, 409)
    probe("locked", 1)
    cli("load override", deny["content"])
    cli("commit confirmed 2")
    cli("exit")
    rest(dict(format="set", content=commands), 409)
    probe("pending", 0)
    cli("rollback")
    probe("rollback", 1)
    changed = rest(deny)
    repeated = rest(deny)
    if not changed["changed"] or repeated["changed"] or repeated["revision"] != changed["revision"]:
        raise RuntimeError("non-idempotent apply")
    probe("rest-deny", 0)
    cli("restore", backup)
    if rest()["hash"] != before["hash"]:
        raise RuntimeError("backup round-trip mismatch")
    probe("restored", 1)
    return before["hash"]


saved = None
for attempt in range(2):
    with subprocess.Popen(cmd) as daemon:
        try:
            with socket.socket(socket.AF_UNIX) as sock:
                sock.settimeout(10)
                for _ in range(100):
                    if daemon.poll() is not None:
                        raise RuntimeError("daemon terminated")
                    try:
                        sock.connect(str(root / "cli-api"))
                        break
                    except (FileNotFoundError, ConnectionRefusedError):
                        time.sleep(.05)
                else:
                    raise RuntimeError("daemon readiness timeout")
                with sock.makefile("rwb", buffering=0) as stream:
                    saved = exercise(stream, saved)
        finally:
            daemon.terminate()
            daemon.wait(timeout=10)
    if daemon.returncode != 0:
        raise RuntimeError(("daemon shutdown", daemon.returncode))
print("PASS: six management transports, RBAC, lock, pending, rollback, idempotence, restore and restart")
