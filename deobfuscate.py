#!/usr/bin/env python3
"""Code deobfuscator (layer 4).

Scans Python/JS files and unmasks obfuscated strings:
base64/base32/hex (recursive), split-and-joined strings ("htt"+"ps://"),
sequential chr() calls, bytes([...]), and detected rot13.
Decoded results containing dangerous patterns are flagged.

IMPORTANT: this tool does NOT run the code it unmasks. It only
decodes text.

Usage:
  python3 deobfuscate.py <folder-or-file>
  python3 checker.py --deobfuscate examples/obfuscated
"""
import base64
import binascii
import codecs
import os
import re
import sys
from datetime import datetime

EXTS = {".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"}
SKIP_DIRS = {"node_modules", ".venv", "venv", "__pycache__", ".git", "reports"}
SKIP_FILES = {"deobfuscate.py", "audit.py"}

DANGER_WORDS = [
    "http://", "https://", "seed", "mnemonic", "private key", "private_key",
    "password", "passwd", "api_key", "apikey", "token", "secret",
    "os.system", "subprocess", "eval(", "exec(", "socket", "rm -rf",
    ".env", "id_rsa", "wallet", "curl ", "wget ", "/bin/sh", "/bin/bash",
    "powershell", "chmod", "base64",
]
URL_RE = re.compile(r"https?://[^\s\"'<>]+|(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?|"
                    r"[a-z0-9-]+\.(?:xyz|top|click|zip|mov|tk|ml|ga|cf|com|net|org|io)\b",
                    re.IGNORECASE)
STRING_RE = re.compile(r"""(['"])((?:\\.|(?!\1).)*?)\1""")
CONCAT_RE = re.compile(r"""(?:(['"])((?:\\.|(?!\1).)*?)\1\s*\+\s*){1,}(['"])((?:\\.|(?!\3).)*?)\3""")
CHR_RE = re.compile(r"(?:chr\(\s*\d{1,3}\s*\)\s*\+\s*){2,}chr\(\s*\d{1,3}\s*\)")
BYTES_RE = re.compile(r"bytes\(\s*\[([\d,\s]+)\]\s*\)")
B64_RE = re.compile(r"^[A-Za-z0-9+/]{16,}={0,2}$")
B32_RE = re.compile(r"^[A-Z2-7]{16,}={0,6}$")
HEX_RE = re.compile(r"^(?:0x)?[0-9a-fA-F]{16,}$")


def printable_ratio(text):
    if not text:
        return 0.0
    ok = sum(1 for c in text if c.isprintable() or c in "\n\r\t")
    return ok / len(text)


def danger_hits(text):
    low = text.lower()
    hits = [w for w in DANGER_WORDS if w in low]
    urls = URL_RE.findall(text)
    return hits, urls


def try_decode_once(s):
    """Try one layer of decoding. Returns (kind, result) or None."""
    stripped = s.strip()
    # hex
    if HEX_RE.match(stripped) and len(stripped.replace("0x", "")) % 2 == 0:
        try:
            raw = bytes.fromhex(stripped.replace("0x", ""))
            text = raw.decode("utf-8")
            if printable_ratio(text) > 0.9 and len(text) >= 4:
                return "hex", text
        except (ValueError, UnicodeDecodeError):
            pass
    # base32
    if B32_RE.match(stripped) and len(stripped) % 8 == 0:
        try:
            raw = base64.b32decode(stripped)
            text = raw.decode("utf-8")
            if printable_ratio(text) > 0.9 and len(text) >= 4:
                return "base32", text
        except (binascii.Error, ValueError, UnicodeDecodeError):
            pass
    # base64 (must be canonical: re-encoding must match, reducing false positives)
    if B64_RE.match(stripped) and len(stripped) % 4 == 0:
        try:
            raw = base64.b64decode(stripped, validate=True)
            if base64.b64encode(raw).decode() == stripped:
                text = raw.decode("utf-8")
                if printable_ratio(text) > 0.9 and len(text) >= 4:
                    # Avoid ordinary words that happen to be valid base64:
                    # the result must contain a space/symbol/keyword/URL,
                    # or the original string must be long enough.
                    hits, urls = danger_hits(text)
                    if hits or urls or " " in text or len(stripped) >= 40:
                        return "base64", text
        except (binascii.Error, ValueError, UnicodeDecodeError):
            pass
    return None


def decode_recursive(s, max_layers=3):
    """Decode layer by layer. Returns (list_of_kinds, final_result) or None."""
    layers = []
    current = s
    for _ in range(max_layers):
        decoded = try_decode_once(current)
        if not decoded:
            break
        kind, current = decoded
        layers.append(kind)
    if not layers:
        return None
    return layers, current


def unescape(s):
    try:
        return codecs.decode(s, "unicode_escape")
    except (UnicodeDecodeError, ValueError):
        return s


def scan_file(filepath):
    findings = []
    try:
        with open(filepath, encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
    except OSError:
        return findings

    def add(lineno, form, obfuscated, result):
        hits, urls = danger_hits(result)
        findings.append({
            "file": filepath, "line": lineno, "form": form,
            "obfuscated": obfuscated[:120], "result": result[:300],
            "danger": hits, "url": urls,
            "risk": "critical" if (hits or urls) else "medium",
        })

    for lineno, line in enumerate(lines, 1):
        stripped = line.strip()
        if stripped.startswith(("#", "//")):
            continue
        # 1. Split-and-joined strings: "htt" + "ps://..."
        for match in CONCAT_RE.finditer(line):
            parts = [unescape(g) for g in re.findall(r"""(['"])((?:\\.|(?!\1).)*?)\1""", match.group(0)) for g in [g[1]]]
            joined = "".join(parts)
            if len(joined) >= 6:
                decoded = decode_recursive(joined)
                result = decoded[1] if decoded else joined
                form = "split-and-joined string" + (f" + {'+'.join(decoded[0])}" if decoded else "")
                hits, urls = danger_hits(result)
                if hits or urls or decoded:
                    add(lineno, form, match.group(0), result)
        # 2. Sequential chr() calls
        for match in CHR_RE.finditer(line):
            numbers = [int(n) for n in re.findall(r"chr\(\s*(\d{1,3})\s*\)", match.group(0))]
            if all(0 <= n < 256 for n in numbers):
                text = "".join(chr(n) for n in numbers)
                decoded = decode_recursive(text)
                add(lineno, "sequential chr()" + (f" + {'+'.join(decoded[0])}" if decoded else ""),
                    match.group(0), decoded[1] if decoded else text)
        # 3. bytes([...])
        for match in BYTES_RE.finditer(line):
            numbers = [int(n) for n in match.group(1).split(",") if n.strip()]
            if numbers and all(0 <= n < 256 for n in numbers):
                try:
                    text = bytes(numbers).decode("utf-8")
                except UnicodeDecodeError:
                    continue
                if printable_ratio(text) > 0.9:
                    decoded = decode_recursive(text)
                    add(lineno, "bytes([...])" + (f" + {'+'.join(decoded[0])}" if decoded else ""),
                        match.group(0), decoded[1] if decoded else text)
        # 4. Single encoded strings / rot13
        for match in STRING_RE.finditer(line):
            s = unescape(match.group(2))
            if len(s) < 8:
                continue
            decoded = decode_recursive(s)
            if decoded:
                add(lineno, "+".join(decoded[0]), s, decoded[1])
                continue
            # rot13 only when the decoded result is clearly dangerous/has a URL,
            # so ordinary text is not flagged.
            rot = codecs.decode(s, "rot_13")
            hits, urls = danger_hits(rot)
            if hits or urls:
                add(lineno, "rot13", s, rot)
    return findings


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
    files = list(iter_files(path))
    findings = []
    for filepath in files:
        findings.extend(scan_file(filepath))
    # Dedupe identical findings (a concatenation is also caught as single strings)
    seen = set()
    unique = []
    for finding in findings:
        key = (finding["file"], finding["line"], finding["result"])
        if key in seen:
            continue
        seen.add(key)
        unique.append(finding)
    unique.sort(key=lambda x: (0 if x["risk"] == "critical" else 1, x["file"], x["line"]))
    return files, unique


def build_report(path, files, findings):
    lines = ["# Code Deobfuscation Report", "",
             f"- Scanned: {path}",
             f"- Date: {datetime.now().strftime('%d-%m-%Y %H:%M')}",
             f"- Files checked: {len(files)}",
             f"- Obfuscated strings unmasked: {len(findings)}", ""]
    if not findings:
        lines.append("No obfuscated strings were unmasked. This is not a "
                     "guarantee that the code is clean — obfuscation with an "
                     "external key (encryption whose key is fetched later) "
                     "is not visible here.")
    for finding in findings:
        lines.append(f"## [{finding['risk'].upper()}] {finding['form']} — {finding['file']}:{finding['line']}")
        lines.append("")
        lines.append(f"- Obfuscated: `{finding['obfuscated']}`")
        lines.append(f"- Unmasked as: `{finding['result']}`")
        if finding["url"]:
            lines.append(f"- Hidden URL/address: {', '.join(finding['url'])}")
        if finding["danger"]:
            lines.append(f"- Dangerous patterns in the decoded result: {', '.join(finding['danger'])}")
        lines.append("")
    lines.append("> Honest note: this tool decodes text; it does not run code. "
                 "Externally-keyed encryption and rare-condition triggers are "
                 "not caught at this layer — continue to the sandbox test.")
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
    report = build_report(path, files, findings)
    print(report)
    base = os.path.dirname(os.path.abspath(__file__))
    report_dir = os.path.join(base, "reports")
    os.makedirs(report_dir, exist_ok=True)
    out = os.path.join(report_dir, "deobfuscate-" + datetime.now().strftime("%Y%m%d-%H%M%S") + ".md")
    with open(out, "w", encoding="utf-8") as f:
        f.write(report)
    print(f"Report saved: {out}")
    return 2 if any(finding["risk"] == "critical" for finding in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
