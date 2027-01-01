import unittest
import sys
import os
import tempfile

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '../src')))

from ssh_auditor import audit_config, parse_sshd_config

SECURE = (
    "PermitRootLogin no\n"
    "PasswordAuthentication no\n"
    "X11Forwarding no\n"
    "ClientAliveInterval 300\n"
)

class TestSSHAuditor(unittest.TestCase):
    def parse_text(self, text):
        fd, path = tempfile.mkstemp()
        try:
            with os.fdopen(fd, "w") as f:
                f.write(text)
            return parse_sshd_config(path)
        finally:
            os.remove(path)

    def findings_for(self, text):
        return " ".join(audit_config(self.parse_text(text)))

    def test_parse_and_audit(self):
        findings = self.findings_for(
            "# Comment\n"
            "PermitRootLogin yes\n"
            "PasswordAuthentication yes\n"
        )
        self.assertIn("PermitRootLogin", findings)
        self.assertIn("PasswordAuthentication", findings)
        self.assertIn("ClientAliveInterval", findings)  # Missing

    def test_secure_config_has_no_findings(self):
        self.assertEqual(audit_config(self.parse_text(SECURE)), [])

    def test_equals_syntax_is_parsed(self):
        findings = self.findings_for(
            "PermitRootLogin=yes\n"
            "PasswordAuthentication = yes\n"
            "X11Forwarding=yes\n"
            "ClientAliveInterval=300\n"
        )
        self.assertIn("PermitRootLogin", findings)
        self.assertIn("PasswordAuthentication", findings)
        self.assertIn("X11Forwarding", findings)
        self.assertNotIn("ClientAliveInterval", findings)

    def test_first_value_wins(self):
        # sshd uses the first value obtained, so a later "no" does not
        # undo an earlier "yes", and a later "yes" does not override
        # an earlier "no".
        findings = self.findings_for(
            "PermitRootLogin yes\n"
            "PermitRootLogin no\n"
            "PasswordAuthentication no\n"
            "PasswordAuthentication yes\n"
            "ClientAliveInterval 300\n"
        )
        self.assertIn("PermitRootLogin", findings)
        self.assertNotIn("PasswordAuthentication", findings)

    def test_match_block_is_not_global(self):
        findings = self.findings_for(
            SECURE +
            "Match User admin\n"
            "    PermitRootLogin yes\n"
            "    PasswordAuthentication yes\n"
        )
        self.assertEqual(findings, "")

    def test_missing_password_authentication_uses_default_yes(self):
        findings = self.findings_for(
            "PermitRootLogin no\n"
            "ClientAliveInterval 300\n"
        )
        self.assertIn("PasswordAuthentication is missing", findings)
        # PermitRootLogin and X11Forwarding defaults are not "yes".
        self.assertNotIn("PermitRootLogin", findings)
        self.assertNotIn("X11Forwarding", findings)

    def test_client_alive_interval_must_be_positive(self):
        for value in ("0", "-5", "abc"):
            findings = self.findings_for(
                "PasswordAuthentication no\n"
                f"ClientAliveInterval {value}\n"
            )
            self.assertIn("ClientAliveInterval", findings, value)

if __name__ == '__main__':
    unittest.main()
