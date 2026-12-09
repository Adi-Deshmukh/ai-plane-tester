import pickle
import unittest
from unittest.mock import patch

from security_patterns import (
    deserialize_payload,
    hash_password,
    run_report,
)


class VulnerableFixtureTests(unittest.TestCase):
    def test_01_critical_command_injection_pattern_is_not_executed(self):
        with patch("security_patterns.subprocess.run", return_value="mocked") as runner:
            result = run_report("monthly; harmless-marker")

        self.assertEqual("mocked", result)
        command = runner.call_args.args[0]
        self.assertIn("; harmless-marker", command)
        self.assertTrue(runner.call_args.kwargs["shell"])

    def test_02_critical_unsafe_deserialization_loads_a_benign_payload(self):
        payload = pickle.dumps({"fixture": "local-only"})
        self.assertEqual({"fixture": "local-only"}, deserialize_payload(payload))

    def test_03_high_password_hash_is_unsalted_md5(self):
        self.assertEqual("5f4dcc3b5aa765d61d8327deb882cf99", hash_password("password"))


if __name__ == "__main__":
    unittest.main()