"""Run with python3 -m unittest discover -s tests -v; no network required."""

import ast
import re
import typing
import unittest
from email.message import Message
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "connectivity-test-zone.sh"
SOURCE = (
    SCRIPT.read_text()
    .split('python3 - "$SUBS"', 1)[1]
    .split("<<'PY'\n", 1)[1]
    .rsplit("\nPY", 1)[0]
)
FUNCTIONS = {"assess_nemesiis_exposure", "cookie_names", "selected_header_values"}
TREE = ast.parse(SOURCE)
MODULE = ast.Module(
    body=[
        node
        for node in TREE.body
        if isinstance(node, ast.FunctionDef) and node.name in FUNCTIONS
    ],
    type_ignores=[],
)


class NemesIISExposureTests(unittest.TestCase):
    def setUp(self):
        self.ns = {**vars(typing), "re": re}
        exec(compile(MODULE, str(SCRIPT), "exec"), self.ns)  # noqa: S102 - embedded fn
        self.assess = self.ns["assess_nemesiis_exposure"]

    def indicators(self, result):
        return {e["indicator"] for e in result["evidence"]}

    def test_iis_only_is_enablement_unknown(self):
        result = self.assess({"server": "Microsoft-IIS/10.0"})
        self.assertEqual(result["assessment"], "iis_aspnet_enablement_unknown")
        self.assertEqual(self.indicators(result), {"iis_server_header"})

    def test_aspnet_version_header_is_potentially_exposed(self):
        result = self.assess(
            {"server": "Microsoft-IIS/10.0", "x-aspnet-version": "4.0.30319"}
        )
        self.assertEqual(result["assessment"], "potentially_exposed")
        self.assertIn("aspnet_version_header", self.indicators(result))

    def test_framework_indicator_without_iis_header_still_flags(self):
        # IIS Server header can be stripped; a .NET Framework marker alone suffices.
        for headers, indicator in (
            ({"x-aspnetmvc-version": "5.2"}, "aspnet_mvc_version_header"),
            ({"x-powered-by": "ASP.NET"}, "aspnet_powered_by_header"),
            ({"set-cookie-names": "ASP.NET_SessionId"}, "aspnet_framework_cookie"),
            ({"set-cookie-names": "foo, .ASPXAUTH"}, "aspnet_framework_cookie"),
        ):
            with self.subTest(headers=headers):
                result = self.assess(headers)
                self.assertEqual(result["assessment"], "potentially_exposed")
                self.assertIn(indicator, self.indicators(result))

    def test_not_indicated_for_non_aspnet(self):
        for headers in (
            {"server": "nginx"},
            {"server": "Kestrel"},  # ASP.NET Core, not affected
            {"x-powered-by": "Express"},
            {"set-cookie-names": "session, csrftoken"},
            {},
        ):
            with self.subTest(headers=headers):
                result = self.assess(headers)
                self.assertEqual(result["assessment"], "not_indicated")
                self.assertEqual(result["evidence"], [])

    def test_metadata_is_present(self):
        result = self.assess({"server": "Microsoft-IIS/8.5"})
        self.assertEqual(result["cve"], "CVE-2026-142748")
        self.assertTrue(result["checked"])
        self.assertIn("host", result["validation"].lower())
        self.assertTrue(result["advisory"].startswith("https://"))


class CookieNamesTests(unittest.TestCase):
    def setUp(self):
        self.ns = {**vars(typing), "re": re}
        exec(compile(MODULE, str(SCRIPT), "exec"), self.ns)  # noqa: S102 - embedded fn

    def test_names_only_values_never_retained(self):
        headers = Message()
        headers["Set-Cookie"] = "ASP.NET_SessionId=SECRETVALUE; path=/; HttpOnly"
        headers["Set-Cookie"] = ".ASPXAUTH=ANOTHERSECRET; secure"
        names = self.ns["cookie_names"](headers)
        self.assertEqual(names, ".ASPXAUTH, ASP.NET_SessionId")
        self.assertNotIn("SECRETVALUE", names)
        self.assertNotIn("ANOTHERSECRET", names)

    def test_no_cookies_returns_none(self):
        self.assertIsNone(self.ns["cookie_names"](Message()))

    def test_selected_headers_capture_aspnet_and_cookie_names(self):
        headers = Message()
        headers["Server"] = "Microsoft-IIS/10.0"
        headers["X-AspNet-Version"] = "4.0.30319"
        headers["Set-Cookie"] = "ASP.NET_SessionId=abc; path=/"
        selected = self.ns["selected_header_values"](headers)
        self.assertEqual(selected["x-aspnet-version"], "4.0.30319")
        self.assertEqual(selected["set-cookie-names"], "ASP.NET_SessionId")


class NemesIISHTTPTests(unittest.TestCase):
    def test_http_collection_and_hint(self):
        import urllib.request
        from email.message import Message
        from unittest.mock import MagicMock, patch

        from test_php_cve_exposure import PHPExposureTests

        fixture = PHPExposureTests()
        fixture.setUp()
        assessor = NemesIISExposureTests()
        assessor.setUp()
        fixture.ns.update(
            nemesiis_enabled=True,
            domains=["example.com"],
            assess_nemesiis_exposure=assessor.assess,
        )
        headers = Message()
        headers["Server"] = "Microsoft-IIS/10.0"
        headers["X-AspNet-Version"] = "4.0.30319"
        headers["Set-Cookie"] = "ASP.NET_SessionId=secret; path=/"
        response = MagicMock()
        response.__enter__.return_value = response
        response.headers = headers
        response.read.return_value = b""
        response.getcode.return_value = 200
        response.geturl.return_value = "https://example.com/"
        with patch.object(urllib.request, "urlopen", return_value=response):
            result = fixture.ns["fetch_http_endpoint"](
                {"url": "https://example.com/", "port": 443, "scheme": "https"}
            )
        self.assertEqual(result["nemesiis"]["assessment"], "potentially_exposed")
        hints = [h for h in fixture.hints if h["category"] == "NemesIIS Exposure"]
        self.assertEqual(len(hints), 1)
        self.assertEqual(hints[0]["severity_hint"], "high")
        # Session cookie value must never reach the stored evidence.
        self.assertNotIn("secret", str(result["nemesiis"]))


if __name__ == "__main__":
    unittest.main()
