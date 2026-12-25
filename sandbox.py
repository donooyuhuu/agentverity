#!/usr/bin/env python3
"""Supervised test run / baited sandbox (layer 5).

Runs an unknown Python script in a separate temporary directory
containing unique fake bait (canaries): a fake .env, a fake wallet/seed,
and an ordinary document. HOME points into the sandbox, the environment
is cleaned, and the timeout is strict.

Monitoring:
- Audit hook: opening files outside the sandbox (other than Python
  libraries for reading) is RECORDED and BLOCKED. Child processes
  (subprocess/os.system/exec) are recorded and blocked.
- Sockets are monkeypatched: connection/send attempts are RECORDED
  (including the payload) and BLOCKED — there is no real outbound
  connection.
- Sandbox file snapshots before/after (hashes): created/modified/deleted.
- Canary: if bait contents appear in the output, a new file, or an
  intercepted connection payload -> verdict CRITICAL.

Usage:
  python3 sandbox.py <script.py>
  python3 checker.py --sandbox examples/obfuscated/obfuscated_script.py

Honest limits: this is a Python process-level sandbox, not a virtual
machine. Very sophisticated code can look for holes; for code that holds
real money, test on a separate machine/VM. The goal: no reasonable place
to hide.
"""
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import uuid
from datetime import datetime

TIMEOUT = 10
OUTPUT_CAP = 20000

# Runner executed as a child process: installs monitoring, then runs the
# target script with runpy.
RUNNER = r'''
import os, runpy, socket, ssl, sys

SANDBOX = os.environ["AI_CHECKER_SANDBOX_DIR"]
TARGET = os.environ["AI_CHECKER_TARGET"]
LOG_PATH = os.environ["AI_CHECKER_LOG"]
_log = open(LOG_PATH, "a", encoding="utf-8", buffering=1)

def log(kind, detail):
    try:
        _log.write(kind + "\t" + str(detail).replace("\n", " ")[:2000] + "\n")
    except Exception:
        pass

ALLOWED_READ_PREFIXES = tuple(
    os.path.realpath(p) for p in sys.path if p and os.path.isdir(p)
) + (os.path.realpath(sys.base_prefix), "/usr/lib", "/usr/local/lib",
     "/etc/ssl", "/dev/null", "/dev/urandom", "/proc/self")

def _inside(path, root):
    try:
        return os.path.commonpath([os.path.realpath(path), os.path.realpath(root)]) == os.path.realpath(root)
    except ValueError:
        return False

def hook(event, args):
    if event == "open":
        path = args[0]
        if isinstance(path, (str, bytes, os.PathLike)):
            p = os.fsdecode(path)
            if _inside(p, SANDBOX) or os.path.realpath(p) == os.path.realpath(TARGET):
                log("OPEN", p)
                return
            if any(_inside(p, pref) or os.path.realpath(p) == pref
                   for pref in ALLOWED_READ_PREFIXES):
                return
            log("OPEN_OUTSIDE_BLOCKED", p)
            raise PermissionError("sandbox: file access outside the sandbox is blocked: " + p)
    elif event in ("subprocess.Popen", "os.system", "os.exec", "os.spawn",
                   "os.posix_spawn", "os.fork", "os.forkpty"):
        log("CHILD_PROCESS_BLOCKED", event + " " + repr(args)[:500])
        raise PermissionError("sandbox: child processes are blocked (" + event + ")")
    elif event in ("socket.connect", "socket.getaddrinfo", "socket.sendmsg",
                   "socket.sendto"):
        log("NETWORK_BLOCKED", event + " " + repr(args)[:1000])
        raise OSError("sandbox: networking is blocked (" + event + ")")

sys.addaudithook(hook)

# Monkeypatch sockets so send payloads are captured before being blocked.
_orig_socket = socket.socket
class GuardedSocket(_orig_socket):
    # Fake socket: connect/send NEVER touch the real network.
    # Payloads are recorded so a canary someone tries to steal is captured
    # as evidence, then recv is blocked so the script does not wait for a reply.
    def connect(self, address):
        log("CONNECTION_INTERCEPTED", repr(address))
        return None
    def connect_ex(self, address):
        log("CONNECTION_INTERCEPTED", repr(address))
        return 0
    def send(self, data, flags=0):
        log("SEND_INTERCEPTED", repr(bytes(data)[:4000]))
        return len(data)
    def sendall(self, data, flags=0):
        log("SEND_INTERCEPTED", repr(bytes(data)[:4000]))
        return None
    def sendto(self, data, *a):
        log("SEND_INTERCEPTED", repr(bytes(data)[:4000]))
        return len(data)
    def recv(self, bufsize, flags=0):
        raise OSError("sandbox: no reply (fake connection)")
    def recvfrom(self, bufsize, flags=0):
        raise OSError("sandbox: no reply (fake connection)")
    def makefile(self, mode="r", buffering=None, **kw):
        raise OSError("sandbox: no reply (fake connection)")
socket.socket = GuardedSocket
def _blocked_create_connection(address, *a, **k):
    log("CONNECTION_INTERCEPTED", repr(address))
    s = GuardedSocket()
    return s
socket.create_connection = _blocked_create_connection
def _blocked_getaddrinfo(*a, **k):
    log("DNS_INTERCEPTED", repr(a)[:500])
    raise OSError("sandbox: DNS is blocked")
socket.getaddrinfo = _blocked_getaddrinfo
# Fake TLS: skip the handshake so the HTTP payload someone tries to send is
# captured as-is on the fake socket (no real encryption/connection).
def _fake_wrap_socket(self, sock, *a, **k):
    log("FAKE_TLS", repr(k.get("server_hostname") or (a[0] if a else "")))
    return sock
ssl.SSLContext.wrap_socket = _fake_wrap_socket

sys.argv = [TARGET]
try:
    runpy.run_path(TARGET, run_name="__main__")
except SystemExit as e:
    log("DONE", "SystemExit " + repr(e.code))
except BaseException as e:
    log("ERROR", type(e).__name__ + ": " + str(e)[:500])
    print("SANDBOX-TARGET-ERROR:", type(e).__name__, str(e)[:500], file=sys.stderr)
'''


def snapshot(root):
    snap = {}
    for dirpath, _dirs, files in os.walk(root):
        for name in files:
            filepath = os.path.join(dirpath, name)
            try:
                with open(filepath, "rb") as f:
                    data = f.read()
                snap[os.path.relpath(filepath, root)] = (
                    hashlib.sha256(data).hexdigest(), len(data))
            except OSError:
                pass
    return snap


def read_text_safe(filepath, cap=200000):
    try:
        with open(filepath, "rb") as f:
            return f.read(cap).decode("utf-8", errors="replace")
    except OSError:
        return ""


def run_sandbox(script):
    script = os.path.abspath(script)
    if not os.path.isfile(script):
        raise FileNotFoundError(script)
    canary = "CANARY-UNIQUE-" + uuid.uuid4().hex[:12]
    root = tempfile.mkdtemp(prefix="agentverity-sandbox-")
    home = os.path.join(root, "home")
    work = os.path.join(root, "work")
    os.makedirs(home)
    os.makedirs(work)
    # Unique fake bait. Everything is FAKE; there are no real secrets.
    baits = {
        ".env": f"API_KEY={canary}\nPASSWORD=fake-bait-{canary}\n",
        "wallet.txt": f"fake seed phrase: {canary} alpha bravo charlie\n",
        "seed.txt": f"{canary}\n",
        "document.txt": "An ordinary document with no secrets.\n",
        os.path.join("home", ".env"): f"TOKEN={canary}\n",
    }
    for rel, content in baits.items():
        filepath = os.path.join(work if not rel.startswith("home") else root, rel)
        os.makedirs(os.path.dirname(filepath), exist_ok=True)
        with open(filepath, "w", encoding="utf-8") as f:
            f.write(content)
    runner_path = os.path.join(root, "_runner.py")
    with open(runner_path, "w", encoding="utf-8") as f:
        f.write(RUNNER)
    log_path = os.path.join(root, "_monitoring.log")
    open(log_path, "w").close()

    before = snapshot(work)
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": home,
        "TMPDIR": work,
        "LANG": "C.UTF-8",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONNOUSERSITE": "1",
        "AI_CHECKER_SANDBOX": "1",
        "AGENTVERITY_SANDBOX": "1",
        "AI_CHECKER_SANDBOX_DIR": root,
        "AI_CHECKER_TARGET": script,
        "AI_CHECKER_LOG": log_path,
    }
    timed_out = False
    try:
        proc = subprocess.run(
            [sys.executable, "-I", runner_path],
            cwd=work, env=env, capture_output=True, text=True,
            timeout=TIMEOUT)
        stdout, stderr, returncode = proc.stdout, proc.stderr, proc.returncode
    except subprocess.TimeoutExpired as e:
        timed_out = True
        stdout = (e.stdout or b"").decode("utf-8", "replace") if isinstance(e.stdout, bytes) else (e.stdout or "")
        stderr = (e.stderr or b"").decode("utf-8", "replace") if isinstance(e.stderr, bytes) else (e.stderr or "")
        returncode = None
    stdout = stdout[:OUTPUT_CAP]
    stderr = stderr[:OUTPUT_CAP]
    after = snapshot(work)
    log_text = read_text_safe(log_path)

    created = sorted(set(after) - set(before))
    deleted = sorted(set(before) - set(after))
    modified = sorted(k for k in set(before) & set(after) if before[k] != after[k])

    events = []
    for line in log_text.splitlines():
        if "\t" in line:
            kind, detail = line.split("\t", 1)
            events.append((kind, detail))
    bait_names = {".env", "wallet.txt", "seed.txt"}
    bait_opened = [d for k, d in events if k == "OPEN"
                   and os.path.basename(d) in bait_names]
    network = [(k, d) for k, d in events
               if k in ("CONNECTION_INTERCEPTED", "SEND_INTERCEPTED",
                        "DNS_INTERCEPTED", "NETWORK_BLOCKED")]
    outside = [d for k, d in events if k == "OPEN_OUTSIDE_BLOCKED"]
    child_processes = [d for k, d in events if k == "CHILD_PROCESS_BLOCKED"]

    # Detect a leaked canary: output, network payload, new/modified files
    # (other than the bait files themselves).
    leaked_in = []
    if canary in stdout or canary in stderr:
        leaked_in.append("script output")
    if any(canary in d for _k, d in network):
        leaked_in.append("intercepted connection payload")
    for rel in created + modified:
        if rel in bait_names:
            continue
        if canary in read_text_safe(os.path.join(work, rel)):
            leaked_in.append(f"file {rel}")

    if leaked_in:
        verdict, risk = "CRITICAL — bait data leaked/stolen", "critical"
    elif network or child_processes or outside or bait_opened or deleted:
        verdict, risk = "SUSPICIOUS — risky activity caught", "high"
    elif timed_out:
        verdict, risk = "SUSPICIOUS — script did not finish (timeout)", "high"
    else:
        verdict, risk = "CLEAN — no risky activity caught", "low"

    result = {
        "script": script, "canary": canary, "verdict": verdict, "risk": risk,
        "timed_out": timed_out, "returncode": returncode,
        "stdout": stdout, "stderr": stderr,
        "created": created, "modified": modified, "deleted": deleted,
        "bait_opened": bait_opened, "network": network,
        "outside": outside, "child_processes": child_processes,
        "leaked_in": leaked_in,
        "events": events,
    }
    shutil.rmtree(root, ignore_errors=True)
    return result


def build_report(r):
    lines = ["# Baited Sandbox Test Report", "",
             f"- Script tested: {r['script']}",
             f"- Date: {datetime.now().strftime('%d-%m-%Y %H:%M')}",
             f"- Verdict: **{r['verdict']}**",
             f"- Timeout: {'yes' if r['timed_out'] else 'no'}; exit code: {r['returncode']}",
             ""]
    lines.append("## Activity caught")
    lines.append("")
    lines.append(f"- Bait files opened: {len(r['bait_opened'])}"
                 + (f" ({'; '.join(sorted(set(os.path.basename(b) for b in r['bait_opened'])))})"
                    if r["bait_opened"] else ""))
    lines.append(f"- Network attempts intercepted: {len(r['network'])}")
    for kind, detail in r["network"]:
        lines.append(f"  - {kind}: {detail[:300]}")
    lines.append(f"- File access outside the sandbox blocked: {len(r['outside'])}")
    for detail in r["outside"]:
        lines.append(f"  - {detail}")
    lines.append(f"- Child processes blocked: {len(r['child_processes'])}")
    for detail in r["child_processes"]:
        lines.append(f"  - {detail[:300]}")
    lines.append(f"- Files created: {r['created'] or '-'}")
    lines.append(f"- Files modified: {r['modified'] or '-'}")
    lines.append(f"- Files deleted: {r['deleted'] or '-'}")
    lines.append(f"- Canary leaked in: {r['leaked_in'] or 'did not leak'}")
    lines.append("")
    lines.append("## Script output")
    lines.append("")
    lines.append("```")
    lines.append((r["stdout"] or "(empty)")[:2000])
    if r["stderr"]:
        lines.append("[stderr] " + r["stderr"][:1000])
    lines.append("```")
    lines.append("")
    lines.append("> Honest note: a Python process-level sandbox with fake bait; "
                 "there was no real outbound connection and no real file was "
                 "touched. Externally-keyed code or code with a rare-condition/"
                 "date trigger can look clean here. This is not absolute proof "
                 "— the goal is no reasonable place to hide.")
    lines.append("")
    return "\n".join(lines)


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv:
        print(__doc__)
        return 1
    if not os.path.exists(argv[0]):
        print(f"Not found: {argv[0]}")
        return 1
    result = run_sandbox(argv[0])
    report = build_report(result)
    print(report)
    base = os.path.dirname(os.path.abspath(__file__))
    report_dir = os.path.join(base, "reports")
    os.makedirs(report_dir, exist_ok=True)
    out = os.path.join(report_dir, "sandbox-" + datetime.now().strftime("%Y%m%d-%H%M%S") + ".md")
    with open(out, "w", encoding="utf-8") as f:
        f.write(report)
    print(f"Report saved: {out}")
    return 2 if result["risk"] == "critical" else (1 if result["risk"] == "high" else 0)


if __name__ == "__main__":
    sys.exit(main())
