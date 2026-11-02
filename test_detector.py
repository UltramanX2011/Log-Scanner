import sys
import unittest
from datetime import datetime, timedelta
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from detector import detect

CONFIG = {"time_window_seconds": 300, "failure_threshold": 10, "username_threshold": 4}

def event(seconds, username="student", ip="192.0.2.15", result="failure"):
    stamp = datetime(2026, 11, 1, 14, 0, 0) + timedelta(seconds=seconds)
    return {
        "timestamp": stamp.isoformat(timespec="seconds"),
        "source_ip": ip, "username": username,
        "service": "sshd", "result": result
    }

class DetectorTests(unittest.TestCase):
    def test_below_failure_threshold_no_alert(self):
        self.assertEqual(detect([event(i) for i in range(9)], CONFIG), [])

    def test_threshold_triggers_failure_alert(self):
        alerts = detect([event(i) for i in range(10)], CONFIG)
        self.assertTrue(any(a["rule"] == "repeated_failures" for a in alerts))

    def test_more_failures_triggers_alert(self):
        alerts = detect([event(i) for i in range(12)], CONFIG)
        self.assertTrue(any(a["rule"] == "repeated_failures" for a in alerts))

    def test_old_failures_outside_window(self):
        alerts = detect([event(i * 60) for i in range(10)], CONFIG)
        self.assertFalse(any(a["rule"] == "repeated_failures" for a in alerts))

    def test_many_distinct_accounts(self):
        names = ["alice", "bob", "carol", "dave"]
        alerts = detect([event(i, username=name) for i, name in enumerate(names)], CONFIG)
        self.assertTrue(any(a["rule"] == "multi_account_targeting" for a in alerts))

    def test_repeated_same_account_is_one_username(self):
        alerts = detect([event(i, username="alice") for i in range(8)], CONFIG)
        self.assertFalse(any(a["rule"] == "multi_account_targeting" for a in alerts))

    def test_successes_do_not_count_as_failures(self):
        alerts = detect([event(i, result="success") for i in range(15)], CONFIG)
        self.assertEqual(alerts, [])

    def test_sources_tracked_separately(self):
        data = [event(i, ip="192.0.2.15") for i in range(5)]
        data += [event(i, ip="192.0.2.16") for i in range(5)]
        self.assertFalse(any(a["rule"] == "repeated_failures" for a in detect(data, CONFIG)))

    def test_malformed_record_does_not_crash(self):
        self.assertEqual(detect([{"bad": "record"}], CONFIG), [])

    def test_multiple_events(self):
        events = [event(i) for i in range(10)]
        self.assertTrue(detect(events, CONFIG))

if __name__ == "__main__":
    unittest.main()
