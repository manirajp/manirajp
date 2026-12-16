import tempfile
import unittest
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from logsentinel import analyze, extract_source_ip

class LogSentinelTests(unittest.TestCase):
    def test_extract_failed_password_ip(self):
        line = "sshd: Failed password for root from 203.0.113.8 port 22 ssh2"
        self.assertEqual(extract_source_ip(line), "203.0.113.8")

    def test_reject_invalid_octet(self):
        line = "sshd: Failed password for root from 999.0.0.1 port 22 ssh2"
        self.assertIsNone(extract_source_ip(line))

    def test_counts_and_threshold(self):
        content = (
            "sshd: Failed password for root from 203.0.113.8 port 22 ssh2\n"
            "sshd: Invalid user demo from 203.0.113.8 port 22\n"
            "sshd: Failed password for user from 198.51.100.3 port 22 ssh2\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "auth.log"
            p.write_text(content, encoding="utf-8")
            report = analyze(p, 2)
        self.assertEqual(report["events_parsed"], 3)
        self.assertEqual(report["sources_at_or_above_threshold"], {"203.0.113.8": 2})

if __name__ == "__main__":
    unittest.main()
