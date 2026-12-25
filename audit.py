#!/usr/bin/env python3
"""Simple static code audit for code written/run by an AI agent.

Scans Python/JS files for risky patterns: sending data out, storing
secrets, dynamic execution, reading sensitive files, hidden connections,
obfuscation, and mass deletion.

Usage:
  python3 audit.py <folder-or-file>
  python3 audit.py examples/clean
  python3 audit.py examples/dirty

Honest note: this is a pattern scanner. It can produce false positives
(legitimate code flagged) and false negatives (dangerous code slipping
through, e.g. when obfuscated). A finding is material for manual
verification, not a verdict.
"""
import os
import re
import sys
from datetime import datetime

EXTS = {".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"}
SKIP_DIRS = {"node_modules", ".venv", "venv", "__pycache__", ".git", "reports"}
SKIP_FILES = {"audit.py"}  # this file itself contains the search patterns

# (id, category, risk, regex, plain-language explanation, verification advice)
RULES = [
    ("AUD-01", "Sending data out", "high",
     r"(requests\.(post|put|patch)|urllib\.request\.urlopen|httpx\.(post|put)|fetch\s*\(|axios\.(post|put|get))",
     "The code sends/fetches data over the network. This can be legitimate (an official API), or it can leak data to someone else's server.",
     "Check the destination address: is it an official domain you recognize? What data is being sent?"),
    ("AUD-02", "Sending data out", "critical",
     r"https?://(?!localhost|127\.0\.0\.1)[a-z0-9.-]+\.(xyz|top|click|zip|mov|tk|ml|ga|cf)\b",
     "The code contains a suspicious domain address (an extension often used for fraud).",
     "Do not run it before you know who owns that domain and what it is for."),
    ("AUD-03", "Storing secrets", "critical",
     r"((seed|mnemonic|private_?key|password|passwd|secret|api_?key|token)\w*\s*[,)=].{0,80}(open\(|write|dump|insert|save)|\.(write|writelines)\s*\([^)]*(seed|mnemonic|private_?key|password|secret|token)|json\.dump\([^)]*(seed|mnemonic|private_?key|password|secret|token))",
     "A secret (seed/private key/password/token) appears to be written to a file/log/database.",
     "Secrets should never be stored by a program. Ask for an explanation and have the storage removed."),
    ("AUD-04", "Storing secrets", "high",
     r"(print|log\w*|console\.log|logger\.\w+)\s*\([^)]*(seed|mnemonic|private_?key|password|secret|token)",
     "A secret is printed to the screen/log. Logs are often stored and can be read by other people.",
     "Check whether the actual secret value is printed, or only its label."),
    ("AUD-05", "Dynamic execution", "high",
     r"\b(eval|exec)\s*\(",
     "The code runs text as a program (eval/exec). That text could come from outside and be dangerous.",
     "Check where the executed text comes from. If it comes from the internet or a user, it is very risky."),
    ("AUD-06", "Dynamic execution", "high",
     r"(os\.system|subprocess\.\w+\([^)]*shell\s*=\s*True|child_process|execSync|spawnSync)",
     "The code runs system commands. This can be legitimate, or it can be used to delete files or install other programs.",
     "Read the exact command. Is it necessary, and can outsiders change its contents?"),
    ("AUD-07", "Reading sensitive files", "critical",
     r"(\.env\b|id_rsa|id_ed25519|\.ssh/|\.aws/|credentials|\.key\b|wallet)",
     "The code touches sensitive files (.env, SSH keys, credentials, wallet).",
     "Make sure this is really necessary and that the file belongs to this program itself, not to something else of yours."),
    ("AUD-08", "Hidden connections", "high",
     r"(socket\.|create_connection|new\s+WebSocket|net\.connect)",
     "The code opens a raw network connection outside the usual channels.",
     "Check which address it connects to and what data passes through."),
    ("AUD-09", "Obfuscation", "critical",
     r"(b64decode|atob|Buffer\.from\([^)]*base64)",
     "The code decodes encoded text (base64). This is often used to hide dangerous commands from readers.",
     "Decode its contents and read them. Honest code does not need to hide its commands."),
    ("AUD-10", "Obfuscation", "medium",
     r"['\"][A-Za-z0-9+/=]{200,}['\"]",
     "There is a very long encoded text in the code — it could contain a hidden program.",
     "Ask what it contains. If it cannot be explained, do not run it."),
    ("AUD-11", "Mass deletion", "high",
     r"(shutil\.rmtree|os\.removedirs|fs\.rm\(|rmSync|rimraf)",
     "The code deletes a folder together with all its contents at once.",
     "Check which folder is deleted and whether there are safeguards (confirmation/folder limits)."),
    ("AUD-12", "Mass deletion", "medium",
     r"(os\.remove|os\.unlink|fs\.unlink|unlinkSync)",
     "The code deletes files.",
     "Check which files, and whether deleting them is really this program's job."),
]

RISK_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def iter_files(path):
    if os.path.isfile(path):
        yield path
        return
    for root, dirs, files in os.walk(path):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for name in sorted(files):
            if name in SKIP_FILES:
                continue
            if os.path.splitext(name)[1].lower() in EXTS:
                yield os.path.join(root, name)


def scan(path):
    findings = []
    files = list(iter_files(path))
    for filepath in files:
        try:
            with open(filepath, encoding="utf-8", errors="replace") as f:
                lines = f.readlines()
        except OSError:
            continue
        for lineno, line in enumerate(lines, 1):
            stripped = line.strip()
            if stripped.startswith(("#", "//")):
                continue  # pure comment lines are skipped
            for rule_id, category, risk, pattern, explanation, advice in RULES:
                if re.search(pattern, line, re.IGNORECASE):
                    findings.append({
                        "id": rule_id, "category": category, "risk": risk,
                        "file": filepath, "line": lineno,
                        "code": stripped[:160],
                        "explanation": explanation, "advice": advice,
                    })
    findings.sort(key=lambda x: (RISK_ORDER[x["risk"]], x["file"], x["line"]))
    return files, findings


def build_audit_report(path, files, findings):
    lines = []
    lines.append("# Code Audit Report")
    lines.append("")
    lines.append(f"- Scanned: {path}")
    lines.append(f"- Date: {datetime.now().strftime('%d-%m-%Y %H:%M')}")
    lines.append(f"- Files checked: {len(files)}")
    counts = {}
    for finding in findings:
        counts[finding["risk"]] = counts.get(finding["risk"], 0) + 1
    summary = ", ".join(f"{k}: {counts[k]}" for k in sorted(counts, key=lambda r: RISK_ORDER[r]))
    lines.append(f"- Findings: {len(findings)}" + (f" ({summary})" if summary else ""))
    lines.append("")
    if not findings:
        lines.append("No risky patterns were found. This is not a guarantee "
                     "that the code is safe — a pattern scanner can miss "
                     "dangerous code that has been obfuscated.")
    for finding in findings:
        lines.append(f"## [{finding['risk'].upper()}] {finding['category']} — {finding['file']}:{finding['line']}")
        lines.append("")
        lines.append(f"```\n{finding['code']}\n```")
        lines.append(f"- What it means: {finding['explanation']}")
        lines.append(f"- Manual check: {finding['advice']}")
        lines.append("")
    lines.append("> Honest note: a pattern scanner can produce false positives "
                 "(legitimate code flagged) and false negatives (dangerous "
                 "code slipping through). Findings are material for manual "
                 "verification, not a verdict.")
    lines.append("")
    return "\n".join(lines)


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv:
        print(__doc__)
        return 1
    path = argv[0]
    if not os.path.exists(path):
        print(f"Not found: {path}")
        return 1
    files, findings = scan(path)
    report = build_audit_report(path, files, findings)
    print(report)
    base = os.path.dirname(os.path.abspath(__file__))
    report_dir = os.path.join(base, "reports")
    os.makedirs(report_dir, exist_ok=True)
    out = os.path.join(report_dir, "audit-" + datetime.now().strftime("%Y%m%d-%H%M%S") + ".md")
    with open(out, "w", encoding="utf-8") as f:
        f.write(report)
    print(f"Report saved: {out}")
    critical = sum(1 for finding in findings if finding["risk"] == "critical")
    return 2 if critical else 0


if __name__ == "__main__":
    sys.exit(main())
