import importlib.util
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

SCRIPT = Path(__file__).resolve().parent.parent / "valinvo" / "tools" / "check_before_send.py"
spec = importlib.util.spec_from_file_location("check_before_send", SCRIPT)
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)


class CheckBeforeSendTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.invoice = Path(folder.name) / "invoice.xml"
        self.invoice.write_text("<Invoice/>", encoding="utf-8")

    def run_check(self, answer, env=None, path=None):
        seen = []

        def urlopen(request, timeout):
            seen.append(request)
            if isinstance(answer, Exception):
                raise answer
            return io.BytesIO(answer.encode("utf-8"))

        with mock.patch.dict(os.environ, env or {}, clear=True), mock.patch.object(tool, "OPEN", urlopen), \
                redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            return tool.check(str(path or self.invoice)), seen

    def test_only_a_valid_answer_allows_sending(self):
        self.assertEqual(0, self.run_check(json.dumps({"valid": True, "errors": []}))[0])
        self.assertEqual(1, self.run_check(json.dumps({"valid": False, "errors": [{"ruleId": "BR-01"}]}))[0])
        self.assertEqual(1, self.run_check(json.dumps({"valid": True, "errors": [{"ruleId": "BR-01"}]}))[0])
        for answer in ("<html>", "{}", json.dumps({"error": "rate_limited"}), OSError("down")):
            with self.subTest(answer=str(answer)):
                self.assertEqual(2, self.run_check(answer)[0])
        self.assertEqual(2, self.run_check("{}", path="missing.xml")[0])

    def test_no_redirects_and_no_plain_http_to_another_host(self):
        self.assertIsNone(tool.NoRedirect().redirect_request(None, None, 302, "", {}, "http://other.example/"))
        code, seen = self.run_check("{}", {"VALINVO_URL": "http://remote.example", "VALINVO_API_KEY": "test-key"})
        self.assertEqual((2, []), (code, seen))

    def test_terms_are_accepted_only_by_the_users_own_setting(self):
        request = self.run_check("{}")[1][0]
        self.assertEqual("https://valinvo.bmk-hub.com/v1/validate", request.full_url)
        self.assertIsNone(request.get_header("X-accept-terms"))
        request = self.run_check("{}", {"VALINVO_ACCEPT_TERMS": "1.0", "VALINVO_URL": "http://localhost:8080/mcp"})[1][0]
        self.assertEqual("http://localhost:8080/v1/validate", request.full_url)
        self.assertEqual("1.0", request.get_header("X-accept-terms"))


if __name__ == "__main__":
    unittest.main()
