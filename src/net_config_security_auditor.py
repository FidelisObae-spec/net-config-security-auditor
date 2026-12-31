#!/usr/bin/env python3
"""net-config-security-auditor: read-only checks on network device configs.

Offline only: reads config text files, never connects to a device.

Example:
    python3 src/net_config_security_auditor.py samples/risky.cfg
    python3 src/net_config_security_auditor.py samples/ --json
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

# Obvious synthetic/weak secrets used by the sample configs and common defaults.
WEAK_SECRETS = {"admin", "cisco", "password", "password1", "changeme", "default", "secret"}

LINE_RULES = [
    # (rule id, severity, pattern, message)
    ("TELNET_TRANSPORT", "high", r"transport\s+input\s+[^\n]*\btelnet\b",
     "Telnet is enabled for management access — prefer SSH only (transport input ssh)."),
    ("HTTP_SERVER_ENABLED", "high", r"^\s*ip\s+http\s+server\s*$",
     "Plain HTTP management server enabled — use 'ip http secure-server' instead."),
    ("SNMP_DEFAULT_COMMUNITY", "high", r"snmp-server\s+community\s+(public|private)\b",
     "Default SNMP community string (public/private) — set a strong unique community or use SNMPv3."),
    ("PASSWORD_ENCRYPTION_OFF", "medium", r"^\s*no\s+service\s+password-encryption\b",
     "service password-encryption is disabled — clear-text passwords may be stored."),
    ("SSH_V1_ALLOWED", "medium", r"ip\s+ssh\s+version\s+1\b",
     "SSH version 1 is allowed — require SSH version 2 (ip ssh version 2)."),
]

PASSWORD_RE = re.compile(r"(?:^|\s)(?:password|secret)\s+(?:\d+\s+)?(\S+)")
SSH_KEY_RE = re.compile(r"crypto\s+key\s+generate\s+rsa|ip\s+ssh\s+version\s+2", re.IGNORECASE)
BANNER_RE = re.compile(r"^\s*banner\s+(login|motd|exec)\b", re.IGNORECASE | re.MULTILINE)


def _finding(rule, severity, line_no, line, message):
    return {"rule": rule, "severity": severity, "line_no": line_no,
            "line": line.strip(), "message": message}


def audit_config(text: str, source: str = "<config>") -> list[dict]:
    """Audit one config's text; return findings sorted by line number."""
    findings: list[dict] = []
    lines = text.splitlines()
    compiled = [(r, s, re.compile(p, re.IGNORECASE), m) for r, s, p, m in LINE_RULES]
    for idx, line in enumerate(lines, start=1):
        if not line.strip() or line.strip().startswith("!"):
            continue
        for rule, severity, pattern, message in compiled:
            if pattern.search(line):
                findings.append(_finding(rule, severity, idx, line, message))
        pw = PASSWORD_RE.search(line)
        if pw:
            secret = pw.group(1).strip()
            if secret.lower() in WEAK_SECRETS or len(secret) < 8:
                findings.append(_finding(
                    "WEAK_OR_DEFAULT_PASSWORD", "high", idx, line,
                    "Password looks weak/default or shorter than 8 characters "
                    "(value not repeated here) — replace it and store it encrypted."))
    if not SSH_KEY_RE.search(text):
        findings.append(_finding(
            "SSH_HARDENING_NOT_FOUND", "low", 0, "",
            "No SSH RSA key generation or 'ip ssh version 2' found — check SSH is configured."))
    if not BANNER_RE.search(text):
        findings.append(_finding(
            "LOGIN_BANNER_MISSING", "low", 0, "",
            "No login/MOTD banner found — add a legal-access banner where policy requires one."))
    for f in findings:
        f["source"] = source
    return sorted(findings, key=lambda f: (f["line_no"], f["rule"]))


def audit_paths(paths) -> list[dict]:
    findings: list[dict] = []
    for raw in paths:
        path = Path(raw)
        files = sorted(path.rglob("*")) if path.is_dir() else [path]
        for f in files:
            if f.is_file():
                findings.extend(audit_config(f.read_text(encoding="utf-8", errors="replace"), source=str(f)))
    return findings


def summarise(findings) -> dict:
    counts = {"high": 0, "medium": 0, "low": 0}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    return counts


def format_findings(findings) -> str:
    if not findings:
        return "No findings — no high/medium/low issues matched the audit rules."
    out = []
    for f in findings:
        where = f"{f['source']}:{f['line_no']}" if f["line_no"] else f["source"]
        out.append(f"[{f['severity'].upper()}] {where} {f['rule']}: {f['message']}")
    return "\n".join(out)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Read-only offline config security auditor for network device configs.")
    parser.add_argument("paths", nargs="+", help="Config file(s) or a directory of config files")
    parser.add_argument("--json", action="store_true", help="print findings as JSON")
    args = parser.parse_args(argv)
    try:
        findings = audit_paths(args.paths)
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps({"findings": findings, "summary": summarise(findings)}, indent=2))
    else:
        print(format_findings(findings))
        print(f"Summary: {summarise(findings)}")
    # Exit 2 when anything high-severity needs attention (consistent with sibling tools).
    return 2 if any(f["severity"] == "high" for f in findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
