import unittest
import sys
import os

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '../src')))

from ssh_auditor import audit_config, parse_sshd_config

class TestSSHAuditor(unittest.TestCase):
    def setUp(self):
        self.test_conf = "sshd_config.test"
        with open(self.test_conf, "w") as f:
            f.write("# Comment\n")
            f.write("PermitRootLogin yes\n")
            f.write("PasswordAuthentication yes\n")

    def tearDown(self):
        if os.path.exists(self.test_conf):
            os.remove(self.test_conf)

    def test_parse_and_audit(self):
        config = parse_sshd_config(self.test_conf)
        findings = audit_config(config)
        
        finding_strs = " ".join(findings)
        self.assertIn("PermitRootLogin", finding_strs)
        self.assertIn("PasswordAuthentication", finding_strs)
        self.assertIn("ClientAliveInterval", finding_strs) # Missing

if __name__ == '__main__':
    unittest.main()
