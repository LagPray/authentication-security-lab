import csv
import tempfile
import unittest
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from analyze_auth import analyze


class TestAnalysis(unittest.TestCase):
    def test_sample(self):
        total, failures, alerts = analyze(ROOT / "examples/auth_events.csv")
        self.assertEqual((total, failures, len(alerts)), (17, 15, 3))
        self.assertEqual(sum("T1110.001" in x for x in alerts), 2)
        self.assertEqual(sum("T1110.003" in x for x in alerts), 1)
        self.assertFalse(any("lab_normal" in x for x in alerts))

    def test_window_expiration(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sample.csv"
            with path.open("w", newline="", encoding="utf-8") as file:
                writer = csv.writer(file)
                writer.writerow(["timestamp", "source", "service", "user", "result"])
                for i in range(5):
                    writer.writerow([f"2026-01-01T10:{i * 6:02d}:00Z", "192.0.2.10", "FTP", "lab", "failure"])
            self.assertEqual(analyze(path), (5, 5, []))


if __name__ == "__main__":
    unittest.main()
