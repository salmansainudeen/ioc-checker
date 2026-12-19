#!/usr/bin/env python3
"""
Offline unit tests for ioc_checker.py — no API keys or network needed.

They cover the parts that decide whether a real alert gets triaged correctly:
IOC type detection, un-defanging pasted IOCs, the verdict thresholds, and the
file loader (comments, blanks, dedup, defang). The API calls themselves are not
tested here (they hit live third-party services); the logic around them is.

Run:
    python3 -m unittest test_ioc_checker -v
    # or
    python3 test_ioc_checker.py
"""

import os
import tempfile
import unittest

import ioc_checker as ic


class TestClassify(unittest.TestCase):
    def test_public_ipv4(self):
        self.assertEqual(ic.classify("8.8.8.8"), "ip")
        self.assertEqual(ic.classify("1.1.1.1"), "ip")

    def test_private_ip_is_separated(self):
        for ip in ("192.168.1.20", "10.0.0.5", "172.16.0.1", "127.0.0.1"):
            self.assertEqual(ic.classify(ip), "private_ip", ip)

    def test_hash_types(self):
        self.assertEqual(ic.classify("d41d8cd98f00b204e9800998ecf8427e"), "md5")      # 32
        self.assertEqual(ic.classify("da39a3ee5e6b4b0d3255bfef95601890afd80709"), "sha1")  # 40
        # EICAR test-file SHA256 (harmless AV test string)
        self.assertEqual(
            ic.classify("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"),
            "sha256",
        )

    def test_domain(self):
        self.assertEqual(ic.classify("example.com"), "domain")
        self.assertEqual(ic.classify("sub.domain.co.uk"), "domain")

    def test_unknown(self):
        # note: any syntactically valid domain (even "zz.yy") is a "domain" on purpose —
        # the VT lookup then returns 404/clean for one that doesn't resolve.
        for junk in ("not an ioc", "", "http://x", "12345", "no_dot_here"):
            self.assertEqual(ic.classify(junk), "unknown", junk)


class TestDefang(unittest.TestCase):
    def test_bracket_dot(self):
        self.assertEqual(ic.defang("evil[.]com"), "evil.com")
        self.assertEqual(ic.defang("1.2.3[.]4"), "1.2.3.4")

    def test_hxxp(self):
        self.assertEqual(ic.defang("hxxp://bad.test"), "http://bad.test")

    def test_strips_whitespace(self):
        self.assertEqual(ic.defang("  8.8.8.8\n"), "8.8.8.8")

    def test_clean_passes_through(self):
        self.assertEqual(ic.defang("example.com"), "example.com")


class TestVerdict(unittest.TestCase):
    def test_malicious_thresholds(self):
        self.assertEqual(ic.verdict(75, 0), "MALICIOUS - escalate")   # abuse boundary
        self.assertEqual(ic.verdict(0, 5), "MALICIOUS - escalate")    # vt boundary
        self.assertEqual(ic.verdict(100, 60), "MALICIOUS - escalate")

    def test_suspicious_thresholds(self):
        self.assertEqual(ic.verdict(25, 0), "SUSPICIOUS - review")    # abuse boundary
        self.assertEqual(ic.verdict(0, 1), "SUSPICIOUS - review")     # vt boundary
        self.assertEqual(ic.verdict(74, 4), "SUSPICIOUS - review")    # just under malicious

    def test_clean(self):
        self.assertEqual(ic.verdict(24, 0), "No known bad reputation")
        self.assertEqual(ic.verdict(0, 0), "No known bad reputation")

    def test_handles_none(self):
        # rows can carry empty strings / None before a lookup fills them
        self.assertEqual(ic.verdict(None, None), "No known bad reputation")


class TestLoadIocs(unittest.TestCase):
    def _write(self, text):
        fd, path = tempfile.mkstemp(suffix=".txt", text=True)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        self.addCleanup(os.remove, path)
        return path

    def test_skips_comments_and_blanks(self):
        path = self._write("# a comment\n\n8.8.8.8\n   \n# another\n1.1.1.1\n")
        self.assertEqual(ic.load_iocs(path), ["8.8.8.8", "1.1.1.1"])

    def test_defangs_on_load(self):
        path = self._write("evil[.]com\n")
        self.assertEqual(ic.load_iocs(path), ["evil.com"])

    def test_dedup_preserves_order(self):
        path = self._write("8.8.8.8\n1.1.1.1\n8.8.8.8\n")
        self.assertEqual(ic.load_iocs(path), ["8.8.8.8", "1.1.1.1"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
