"""Unit tests for scripts/check_cve_tags.py, offline. Run: python3 -I -m unittest discover -s tests"""

import io
import json
import pathlib
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import check_cve_tags as chk  # noqa: E402

SIGMA_BLOCK = """\
title: Synthetic Exploit Attempt
logsource:
  product: example
tags:
  - attack.initial-access
  - attack.t1190
  - cve.2021-44228  # the CVE this rule detects
  - 'cve.2023-12345'
detection:
  selection:
    src_ip: 192.0.2.10
  condition: selection
"""

SIGMA_FLOW = "title: x\ntags: [attack.t1190, \"cve.2024-0001\"]\nlevel: high\n"

SQL_RULE = """\
-- id: 00000000-0000-4000-8000-000000000000
-- title: Synthetic SQL Rule
-- tags: attack.initial-access, attack.t1190, cve.2022-22965
-- source: example
--
-- tags: cve.1999-0001 (in prose further down, not the header field)

SELECT 1
-- tags: cve.2000-0002
"""


class Parsing(unittest.TestCase):
    def test_sigma_block_list(self):
        self.assertEqual(chk.sigma_tags(SIGMA_BLOCK),
                         ["attack.initial-access", "attack.t1190", "cve.2021-44228", "cve.2023-12345"])

    def test_sigma_flow_list(self):
        self.assertEqual(chk.sigma_tags(SIGMA_FLOW), ["attack.t1190", "cve.2024-0001"])

    def test_sigma_no_tags(self):
        self.assertEqual(chk.sigma_tags("title: x\nlevel: low\n"), [])

    def test_sigma_nested_tags_key_ignored(self):
        text = "title: x\ndetection:\n  tags:\n    - cve.2021-44228\n  condition: tags\n"
        self.assertEqual(chk.sigma_tags(text), [])

    def test_sql_header_first_tags_line_only(self):
        self.assertEqual(chk.sql_tags(SQL_RULE),
                         ["attack.initial-access", "attack.t1190", "cve.2022-22965"])

    def test_sigma_zero_indent_block(self):
        text = "title: x\ntags:\n- attack.t1190\n- cve.2099-99999\nlevel: high\n"
        self.assertEqual(chk.sigma_tags(text), ["attack.t1190", "cve.2099-99999"])

    def test_sigma_multiline_flow(self):
        text = "title: x\ntags: [attack.t1190,\n  cve.2021-44228,  # comment\n  'cve.2022-0001']\nlevel: high\n"
        self.assertEqual(chk.sigma_tags(text), ["attack.t1190", "cve.2021-44228", "cve.2022-0001"])

    def test_sigma_scalar(self):
        self.assertEqual(chk.sigma_tags("title: x\ntags: cve.2021-44228\n"), ["cve.2021-44228"])

    def test_sigma_empty_tags_key_fails(self):
        for text in ["title: x\ntags:\nlevel: high\n", "title: x\ntags: []\n",
                     "title: x\ntags: [attack.t1190,\n  cve.2021-44228\n"]:
            with self.assertRaises(chk.TagError, msg=text):
                chk.sigma_tags(text)

    def test_sigma_unreadable_form_fails(self):
        for text in ["title: x\ntags: |\n  cve.2021-44228\n",
                     "title: x\ntags:\n  cve.2021-44228\n"]:
            with self.assertRaises(chk.TagError, msg=text):
                chk.sigma_tags(text)

    def test_sql_continuation_line_fails(self):
        for nxt in ["--   cve.2021-44228", "-- attack.t1190"]:
            text = "-- title: x\n-- tags: attack.initial-access\n" + nxt + "\nSELECT 1\n"
            with self.assertRaises(chk.TagError, msg=nxt):
                chk.sql_tags(text)

    def test_sql_no_header(self):
        self.assertEqual(chk.sql_tags("SELECT 1\n-- tags: cve.2021-44228\n"), [])


class Format(unittest.TestCase):
    def test_good(self):
        for tag, cve in [("cve.2021-44228", "CVE-2021-44228"), ("cve.2024-0001", "CVE-2024-0001"),
                         ("cve.2024-1234567", "CVE-2024-1234567")]:
            self.assertEqual(chk.classify(tag), cve, tag)

    def test_malformed(self):
        for tag in ["CVE.2021-44228", "Cve.2021-44228", "cve-2021-44228", "cve.21-44228",
                    "cve.2021-123", "cve.2021-12345678", "cve.2021_44228", "cve.2021-44228a",
                    "cve2021-44228", "cve.CVE-2021-44228", "cve"]:
            self.assertEqual(chk.classify(tag), "malformed", tag)

    def test_not_a_cve_tag(self):
        for tag in ["attack.t1190", "lab.canary", "detection.emerging-threats"]:
            self.assertIsNone(chk.classify(tag), tag)

    def test_matches_intel_bot(self):
        """Every well-formed tag here is one the intel bot's cves_of() reads the same way."""
        try:
            sys.path.insert(0, str(ROOT / "intel"))
            import intel_bot
        except ImportError as e:  # intel_bot needs PyYAML; CI installs it
            self.skipTest(f"intel_bot not importable: {e}")
        for tag in ["cve.2021-44228", "cve.2024-0001", "cve.2024-1234567"]:
            self.assertEqual(intel_bot.cves_of({"tags": [tag]}), {chk.classify(tag)}, tag)


class BothParsers(unittest.TestCase):
    """With PyYAML, every valid form reads the same both ways; a disagreement fails."""

    def setUp(self):
        self.yaml = chk.load_yaml()
        if self.yaml is None:
            self.skipTest("PyYAML not installed; CI installs it")

    def test_forms_agree(self):
        for text in [SIGMA_BLOCK, SIGMA_FLOW,
                     "title: x\ntags:\n- attack.t1190\n- cve.2099-99999\nlevel: high\n",
                     "title: x\ntags: [attack.t1190,\n  cve.2021-44228]\nlevel: high\n",
                     "title: x\ntags: cve.2021-44228\n",
                     "title: a\ntags:\n  - cve.2021-44228\n---\ntitle: b\ntags: [cve.2022-0001]\n"]:
            self.assertEqual(sorted(chk.rule_tags(pathlib.Path("r.yml"), text, self.yaml)),
                             sorted(chk.yaml_tags(text, self.yaml)), text)

    def test_disagreement_fails(self):
        # A quoted comma inside a flow list: YAML reads one tag, the simple reader two.
        text = 'title: x\ntags: ["cve.2021-44228,cve.2022-0001"]\n'
        with self.assertRaises(chk.TagError):
            chk.rule_tags(pathlib.Path("r.yml"), text, self.yaml)


class RecordState(unittest.TestCase):
    def body(self, cve_id, state):
        return json.dumps({"dataType": "CVE_RECORD",
                           "cveMetadata": {"cveId": cve_id, "state": state}}).encode()

    def test_published(self):
        self.assertEqual(chk.record_state("CVE-2021-44228", self.body("CVE-2021-44228", "PUBLISHED")),
                         "PUBLISHED")

    def test_rejected(self):
        self.assertEqual(chk.record_state("CVE-2021-44228", self.body("CVE-2021-44228", "REJECTED")),
                         "REJECTED")

    def test_mismatched_id(self):
        self.assertEqual(chk.record_state("CVE-2021-44228", self.body("CVE-2021-1", "PUBLISHED")),
                         "mismatched id")

    def test_unreadable(self):
        for body in [b"not json", b"[]", b"{}", b'{"cveMetadata": "x"}']:
            self.assertEqual(chk.record_state("CVE-2021-44228", body), "unreadable record", body)


class EndToEnd(unittest.TestCase):
    def run_on(self, files):
        with tempfile.TemporaryDirectory() as d:
            for name, text in files.items():
                p = pathlib.Path(d, name)
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(text)
            out = io.StringIO()
            with redirect_stdout(out):
                code = chk.main(["--rules", d])
            return code, out.getvalue()

    def test_clean_tree_passes(self):
        code, out = self.run_on({"sigma/a.yml": SIGMA_BLOCK, "sql/b.sql": SQL_RULE})
        self.assertEqual(code, 0, out)
        self.assertIn("3 cve tag(s) checked (format only", out)
        self.assertIn(", 0 failed", out)

    def test_no_tags_passes(self):
        code, out = self.run_on({"sigma/a.yml": "title: x\ntags:\n  - attack.t1078\n"})
        self.assertEqual(code, 0, out)
        self.assertIn("0 cve tag(s) checked", out)

    def test_malformed_fails(self):
        code, out = self.run_on({"sigma/a.yml": "title: x\ntags:\n  - CVE.2021-44228\n",
                                 "sql/b.sql": "-- tags: attack.t1190, cve-2021-44228\nSELECT 1\n"})
        self.assertEqual(code, 1, out)
        self.assertIn("2 failed", out)

    def test_unreadable_tags_fail(self):
        code, out = self.run_on({"sigma/a.yml": "title: x\ntags:\nlevel: high\n"})
        self.assertEqual(code, 1, out)
        self.assertIn("tags key present", out)


if __name__ == "__main__":
    unittest.main()
