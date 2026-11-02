import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from parser import parse_log_line

class ParserTests(unittest.TestCase):
    def setUp(self):
        self.failed = "Nov  1 14:20:01 server sshd[101]: Failed password for student from 192.0.2.15 port 5012 ssh2"
        self.success = "Nov  1 14:20:01 server sshd[102]: Accepted password for student from 192.0.2.20 port 5015 ssh2"

    def test_failed_event(self):
        self.assertEqual(parse_log_line(self.failed, 2026)["result"], "failure")

    def test_success_event(self):
        self.assertEqual(parse_log_line(self.success, 2026)["result"], "success")

    def test_username(self):
        self.assertEqual(parse_log_line(self.failed, 2026)["username"], "student")

    def test_source_ip(self):
        self.assertEqual(parse_log_line(self.failed, 2026)["source_ip"], "192.0.2.15")

    def test_timestamp(self):
        self.assertEqual(parse_log_line(self.failed, 2026)["timestamp"], "2026-11-01T14:20:01")

    def test_invalid_user(self):
        line = "Nov  1 14:20:01 server sshd[103]: Failed password for invalid user guest from 192.0.2.15 port 5016 ssh2"
        self.assertEqual(parse_log_line(line, 2026)["username"], "guest")

    def test_malformed_line(self):
        self.assertIsNone(parse_log_line("this is not an ssh log", 2026))

    def test_irrelevant_sshd_line(self):
        self.assertIsNone(parse_log_line("Nov  1 14:20:01 server sshd[9]: Server listening on 0.0.0.0 port 22.", 2026))

    def test_other_ip(self):
        line = self.failed.replace("192.0.2.15", "198.51.100.7")
        self.assertEqual(parse_log_line(line, 2026)["source_ip"], "198.51.100.7")

    def test_public_key_success(self):
        line = "Nov  1 14:20:01 server sshd[104]: Accepted publickey for student from 192.0.2.20 port 5015 ssh2"
        event = parse_log_line(line, 2026)
        self.assertEqual(event["result"], "success")
        self.assertEqual(event["method"], "publickey")

if __name__ == "__main__":
    unittest.main()
