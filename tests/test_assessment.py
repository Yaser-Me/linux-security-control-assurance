import contextlib
import io
import json
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lab"))

from assess import evaluate, ufw_policy
from client import web
from report import emit, result, unresolved


UFW = """Status: active
Default: deny (incoming), allow (outgoing), disabled (routed)
22/tcp                     ALLOW IN    Anywhere
80/tcp                     ALLOW IN    Anywhere
22/tcp (v6)                ALLOW IN    Anywhere (v6)
80/tcp (v6)                ALLOW IN    Anywhere (v6)
"""


class PolicyTests(unittest.TestCase):
    def test_ufw_accepts_exact_baseline(self):
        self.assertTrue(ufw_policy(UFW)[0])

    def test_ufw_rejects_inactive_and_extra_rules(self):
        self.assertFalse(ufw_policy("Status: inactive")[0])
        self.assertFalse(ufw_policy(UFW + "8081/tcp ALLOW IN Anywhere\n")[0])

    def test_web_checks_real_child_as_well_as_directory(self):
        with patch("client.request", side_effect=[(403, "Apache", b""), (200, "Apache", b"NIST synthetic artifact"),
                                                       (200, "Apache", b"")]):
            self.assertEqual([record["status"] for record in web(28080)], ["PASS", "PASS"])
        with patch("client.request", side_effect=[(404, "Apache", b""), (404, "Apache", b""), (200, "Apache", b"")]):
            self.assertEqual(web(28080)[0]["status"], "FAIL")

    def test_expected_runtime_failure_is_an_error(self):
        def missing_tool():
            raise FileNotFoundError()
        with patch.dict("assess.CHECKS", {"synthetic": ("fixture", missing_tool)}):
            self.assertEqual(evaluate("synthetic")["status"], "ERROR")

    def test_exit_codes_separate_policy_failure_and_unverified(self):
        cases = [
            ([result("id", "expected", {}, True)], 0),
            ([result("id", "expected", {}, False)], 1),
            ([unresolved("id", "expected", {}, "ERROR")], 2),
            ([unresolved("id", "expected", {})], 3),
            ([unresolved("id", "expected", {}, "NOT_APPLICABLE")], 0),
        ]
        for records, exit_code in cases:
            with self.subTest(exit_code=exit_code), contextlib.redirect_stdout(io.StringIO()) as output:
                self.assertEqual(emit("final", records), exit_code)
                self.assertEqual(json.loads(output.getvalue())["results"], records)


if __name__ == "__main__":
    unittest.main()
