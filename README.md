# net-config-security-auditor

**Read-only network config security auditor — Python, standard library only**

Reads device configuration files offline and flags the classic mistakes: Telnet for management, plain-HTTP servers, default SNMP communities, weak/default passwords, disabled password encryption, SSHv1, and missing banners. It never connects to a device and never changes a config — it reports reviewable findings you can fix in a change window.

> **Sample data:** everything in `samples/` is **synthetic** — invented hostnames and configs created for this repo. No real device or config was accessed, and the "passwords" in the risky sample are obvious teaching examples, not real credentials.

## Run

```bash
python3 src/net_config_security_auditor.py samples/risky.cfg
python3 src/net_config_security_auditor.py samples/hardened.cfg
python3 src/net_config_security_auditor.py samples/ --json
```

Example output with the risky sample:

```
[LOW] samples/risky.cfg LOGIN_BANNER_MISSING: No login/MOTD banner found — add a legal-access banner where policy requires one.
[LOW] samples/risky.cfg SSH_HARDENING_NOT_FOUND: No SSH RSA key generation or 'ip ssh version 2' found — check SSH is configured.
[MEDIUM] samples/risky.cfg:3 PASSWORD_ENCRYPTION_OFF: service password-encryption is disabled — clear-text passwords may be stored.
[HIGH] samples/risky.cfg:4 WEAK_OR_DEFAULT_PASSWORD: Password looks weak/default or shorter than 8 characters (value not repeated here) — replace it and store it encrypted.
[HIGH] samples/risky.cfg:6 TELNET_TRANSPORT: Telnet is enabled for management access — prefer SSH only (transport input ssh).
[HIGH] samples/risky.cfg:7 HTTP_SERVER_ENABLED: Plain HTTP management server enabled — use 'ip http secure-server' instead.
[HIGH] samples/risky.cfg:8 SNMP_DEFAULT_COMMUNITY: Default SNMP community string (public/private) — set a strong unique community or use SNMPv3.
[MEDIUM] samples/risky.cfg:9 SSH_V1_ALLOWED: SSH version 1 is allowed — require SSH version 2 (ip ssh version 2).
Summary: {'high': 4, 'medium': 2, 'low': 2}
```

Exit code is `2` when any high-severity finding exists (easy to gate in CI), otherwise `0`.

### Rules checked

| Rule | Severity | What it catches |
| --- | --- | --- |
| `TELNET_TRANSPORT` | high | `transport input` includes telnet on VTY lines |
| `HTTP_SERVER_ENABLED` | high | `ip http server` (plain HTTP management) |
| `SNMP_DEFAULT_COMMUNITY` | high | `snmp-server community public/private` |
| `WEAK_OR_DEFAULT_PASSWORD` | high | Known-default or <8-character clear passwords (value never printed) |
| `PASSWORD_ENCRYPTION_OFF` | medium | `no service password-encryption` |
| `SSH_V1_ALLOWED` | medium | `ip ssh version 1` |
| `SSH_HARDENING_NOT_FOUND` | low | No RSA key generation / `ip ssh version 2` found |
| `LOGIN_BANNER_MISSING` | low | No login/MOTD/exec banner found |

## Test

Standard library only — no dependencies to install:

```bash
python3 -m unittest discover -s tests -v
```

## How it works

1. Read each config file (or every file under a directory) as text.
2. Apply one regex per rule to each line, plus whole-config checks for SSH hardening and banners.
3. Print findings with file/line/rule/message, or JSON with a severity summary.

## Limitations

- Line-based checks for Cisco-IOS-style configs; multi-line constructs and vendor variants will need new rules.
- A "no findings" result means these rules matched nothing — it is not a full security certification of a config.
- Weak-password detection is a short denylist plus a length check, not a password cracker (deliberately).

## License

MIT — see `LICENSE`.
