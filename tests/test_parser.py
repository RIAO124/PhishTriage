import unittest
from src.eml_parser import defang_ioc, is_public_ipv4, parse_eml_file
from src.reporter import evaluate_risk


class TestPhishTriage(unittest.TestCase):
    def test_defang_ioc(self):
        self.assertEqual(defang_ioc("[http://malicious.example.com/login](http://malicious.example.com/login)"), "hxxp://malicious[.]example[.]com/login")
        self.assertEqual(defang_ioc("185.220.101.45"), "185[.]220[.]101[.]45")

    def test_public_ipv4_filtering(self):
        self.assertFalse(is_public_ipv4("192.168.1.10"))
        self.assertFalse(is_public_ipv4("10.0.0.5"))
        self.assertFalse(is_public_ipv4("127.0.0.1"))
        self.assertTrue(is_public_ipv4("185.220.101.45"))

    def test_sample_eml_parsing_and_scoring(self):
        parsed = parse_eml_file("samples/suspicious_invoice.eml")
        self.assertTrue(parsed["headers"]["reply_to_mismatch"])
        self.assertEqual(parsed["headers"]["authentication"]["spf"], "fail")
        self.assertEqual(parsed["network_iocs"]["originating_ips"], ["185.220.101.45"])
        self.assertEqual(len(parsed["attachments"]), 1)

        assessment = evaluate_risk(parsed, {"ips": [], "urls": [], "hashes": []})
        self.assertEqual(assessment["verdict"], "HIGH / MALICIOUS")
        self.assertGreaterEqual(assessment["risk_score"], 60)


if __name__ == "__main__":
    unittest.main()
