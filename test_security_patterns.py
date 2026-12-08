import unittest
from unittest.mock import patch

import pickle
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

from security_patterns import (
    TEST_API_KEY,
    authenticate_user,
    cors_headers,
    create_test_database,
    deserialize_payload,
    fetch_url,
    find_user_by_name,
    hash_password,
    may_access_resource,
    public_error_message,
    read_upload,
    render_profile,
    run_report,
    security_headers,
    transfer_funds,
    validate_upload,
    verify_api_key,
)


class VulnerableFixtureTests(unittest.TestCase):
    def test_01_high_sql_injection_returns_an_unmatched_user(self):
        connection = create_test_database()
        try:
            result = find_user_by_name(connection, "' OR '1'='1")
            self.assertEqual("alice", result[1])
        finally:
            connection.close()

    def test_02_high_hardcoded_api_key_is_accepted(self):
        self.assertTrue(verify_api_key(TEST_API_KEY))
        self.assertTrue(TEST_API_KEY.startswith("sk_test_"))

    def test_03_high_authentication_can_be_bypassed(self):
        self.assertTrue(authenticate_user("nobody", "wrong-password"))

    def test_04_high_other_users_resource_is_accessible(self):
        self.assertTrue(may_access_resource("attacker", "another-user"))

    def test_05_high_command_injection_pattern_is_captured_without_execution(self):
        with patch("security_patterns.subprocess.run", return_value="mocked") as runner:
            result = run_report("monthly; harmless-marker")
        self.assertEqual("mocked", result)
        command = runner.call_args.args[0]
        self.assertIn("; harmless-marker", command)
        self.assertTrue(runner.call_args.kwargs["shell"])

    def test_06_high_ssrf_pattern_is_captured_without_network_access(self):
        with patch("security_patterns.urllib.request.urlopen", return_value="mocked response") as opener:
            result = fetch_url("http://127.0.0.1/internal")
        self.assertEqual("mocked response", result)
        opener.assert_called_once_with("http://127.0.0.1/internal", timeout=1)

    def test_07_high_path_traversal_stays_inside_temporary_test_data(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            upload_directory = root / "uploads"
            upload_directory.mkdir()
            (root / "marker.txt").write_text("temporary marker", encoding="utf-8")
            self.assertEqual("temporary marker", read_upload(upload_directory, "../marker.txt"))

    def test_08_medium_unsafe_deserialization_loads_a_benign_local_value(self):
        payload = pickle.dumps({"fixture": "local-only"})
        self.assertEqual({"fixture": "local-only"}, deserialize_payload(payload))

    def test_09_medium_password_hash_is_unsalted_md5(self):
        self.assertEqual("5f4dcc3b5aa765d61d8327deb882cf99", hash_password("password"))

    def test_10_medium_profile_markup_is_not_escaped(self):
        self.assertEqual("<h1><script>test</script></h1>", render_profile("<script>test</script>"))

    def test_11_medium_funds_transfer_has_no_csrf_token_check(self):
        result = transfer_funds("account-1", 10)
        self.assertTrue(result["completed"])
        self.assertNotIn("csrf_token", result)

    def test_12_medium_upload_validation_accepts_an_executable_filename(self):
        self.assertTrue(validate_upload("payload.exe", "image/png"))

    def test_13_medium_cors_allows_every_origin(self):
        self.assertEqual("*", cors_headers("https://untrusted.example")["Access-Control-Allow-Origin"])

    def test_14_low_error_response_exposes_exception_details(self):
        self.assertEqual("database password leaked", public_error_message(RuntimeError("database password leaked")))

    def test_15_low_security_headers_are_missing(self):
        self.assertEqual({}, security_headers())


if __name__ == "__main__":
    unittest.main()