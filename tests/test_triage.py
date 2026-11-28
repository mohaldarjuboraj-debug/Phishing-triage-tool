import unittest
from pathlib import Path

import triage

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


def analyse(name):
    report = triage.parse_email((SAMPLES / name).read_bytes())
    intel = triage.enrich(report)
    return report, intel, triage.score(report, intel)


class TriageTests(unittest.TestCase):
    def test_phishing_sample_is_high_risk(self):
        report, _, (total, verdict, _) = analyse("phishing.eml")
        self.assertEqual(verdict, "HIGH RISK")
        self.assertEqual(report["auth"]["spf"], "fail")
        self.assertEqual(report["origin_ip"], "203.0.113.45")
        self.assertEqual(len(report["mismatched_links"]), 1)
        self.assertEqual(report["attachments"][0]["filename"], "statement.html")

    def test_legitimate_sample_is_low_risk(self):
        report, _, (total, verdict, _) = analyse("legitimate.eml")
        self.assertEqual((total, verdict), (0, "LOW RISK"))
        self.assertEqual(report["urls"], ["https://intranet.company.example/notes"])

    def test_lower_authentication_header_is_ignored(self):
        raw = (b"Authentication-Results: mx; spf=fail\n"
               b"Authentication-Results: forged; spf=pass\n\nhi")
        self.assertEqual(triage.parse_email(raw)["auth"]["spf"], "fail")

    def test_virustotal_hit_raises_score(self):
        report, intel, (before, _, _) = analyse("legitimate.eml")
        intel["urls"][report["urls"][0]] = {"status": "found", "malicious": 5, "suspicious": 0}
        self.assertEqual(triage.score(report, intel)[0], before + 50)

    def test_defang(self):
        self.assertEqual(triage.defang("http://bad.example"), "hxxp://bad[.]example")


if __name__ == "__main__":
    unittest.main()
