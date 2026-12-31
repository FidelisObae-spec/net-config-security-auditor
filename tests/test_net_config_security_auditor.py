import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from net_config_security_auditor import audit_config, summarise  # noqa: E402

RISKY = """
hostname LAB-RTR1
no service password-encryption
enable password cisco
line vty 0 4
 transport input telnet ssh
ip http server
snmp-server community public RO
ip ssh version 1
"""

HARDENED = """
hostname LAB-RTR2
service password-encryption
enable secret 9 $9$synthetic-example-not-a-real-hash-value
banner login # Authorised lab access only #
crypto key generate rsa
ip ssh version 2
ip http secure-server
line vty 0 4
 transport input ssh
"""


def rules(findings):
    return {f["rule"] for f in findings}


class AuditConfigTests(unittest.TestCase):
    def test_risky_config_is_flagged(self):
        findings = audit_config(RISKY, source="risky.cfg")
        found = rules(findings)
        self.assertIn("TELNET_TRANSPORT", found)
        self.assertIn("HTTP_SERVER_ENABLED", found)
        self.assertIn("SNMP_DEFAULT_COMMUNITY", found)
        self.assertIn("WEAK_OR_DEFAULT_PASSWORD", found)
        self.assertIn("PASSWORD_ENCRYPTION_OFF", found)
        self.assertIn("SSH_V1_ALLOWED", found)
        self.assertEqual(summarise(findings)["high"], 4)

    def test_hardened_config_is_clean(self):
        findings = audit_config(HARDENED, source="hardened.cfg")
        self.assertEqual(findings, [])

    def test_missing_banner_and_ssh_are_low_findings(self):
        findings = audit_config("hostname X\n", source="x.cfg")
        found = rules(findings)
        self.assertIn("LOGIN_BANNER_MISSING", found)
        self.assertIn("SSH_HARDENING_NOT_FOUND", found)
        self.assertTrue(all(f["severity"] == "low" for f in findings))

    def test_weak_password_value_not_echoed_in_message(self):
        findings = audit_config("enable password admin\n", source="x.cfg")
        msgs = " ".join(f["message"] for f in findings)
        self.assertNotIn("admin", msgs)


if __name__ == "__main__":
    unittest.main()
