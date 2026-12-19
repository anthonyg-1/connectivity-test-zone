import ast
import re
import typing
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "connectivity-test-zone.sh"
SOURCE = (
    SCRIPT.read_text()
    .split('python3 - "$SUBS"', 1)[1]
    .split("<<'PY'\n", 1)[1]
    .rsplit("\nPY", 1)[0]
)


class Node2ShellTests(unittest.TestCase):
    def setUp(self):
        tree = ast.parse(SOURCE)
        module = ast.Module(
            body=[
                n
                for n in tree.body
                if isinstance(n, ast.FunctionDef)
                and n.name == "assess_node2shell_exposure"
            ],
            type_ignores=[],
        )
        ns = {**vars(typing), "re": re}
        exec(compile(module, str(SCRIPT), "exec"), ns)  # noqa: S102 - local embedded function
        self.assess = ns["assess_node2shell_exposure"]

    def test_boundaries(self):
        for major, minor, patch in ((22, 23, 4), (24, 22, 1), (26, 12, 1)):
            for delta, expected in (
                (-1, "potentially_affected"),
                (0, "patched_version_indicated"),
                (1, "patched_version_indicated"),
            ):
                with self.subTest(major=major, delta=delta):
                    self.assertEqual(
                        self.assess(
                            {"server": f"Node.js/{major}.{minor}.{patch + delta}"}
                        )["assessment"],
                        expected,
                    )

    def test_framework_and_compression_are_not_version_evidence(self):
        self.assertEqual(
            self.assess({"x-powered-by": "Express"})["assessment"],
            "runtime_version_unknown",
        )
        self.assertEqual(
            self.assess({"content-encoding": "br"})["assessment"], "inconclusive"
        )
        for banner in ("Node.js/24.22", "Node.js/24.22.0.1"):
            self.assertNotEqual(
                self.assess({"server": banner})["assessment"], "potentially_affected"
            )

    def test_missing_headers_are_not_evidence(self):
        result = self.assess(
            {
                "server": None,
                "x-powered-by": None,
                "x-node-version": None,
                "x-nodejs-version": "",
            }
        )
        self.assertEqual(result["assessment"], "inconclusive")
        self.assertEqual(result["evidence"], [])
        self.assertEqual(
            self.assess({"server": "nginx", "x-node-version": None})["assessment"],
            "inconclusive",
        )

    def test_old_and_unknown_branches(self):
        for major in (16, 18, 20, 21, 23, 25):
            with self.subTest(major=major):
                result = self.assess({"x-node-version": f"v{major}.1.0"})
                self.assertEqual(result["assessment"], "potentially_affected")
                self.assertTrue(result["evidence"][0]["end_of_life"])
        self.assertEqual(
            self.assess({"server": "Node.js/27.0.0"})["assessment"],
            "unsupported_or_unmapped_version",
        )

    def test_conflicting_and_unsupported_versions(self):
        self.assertEqual(
            self.assess(
                {"server": "Node.js/24.22.0", "x-powered-by": "Node.js/24.22.1"}
            )["assessment"],
            "potentially_affected",
        )
        self.assertEqual(
            self.assess({"server": "Node.js/20.19.0"})["assessment"],
            "potentially_affected",
        )


class Node2ShellHTTPTests(unittest.TestCase):
    def test_http_collection_and_hint(self):
        import urllib.request
        from email.message import Message
        from unittest.mock import MagicMock, patch

        from test_php_cve_exposure import PHPExposureTests

        fixture = PHPExposureTests()
        fixture.setUp()
        assessor = Node2ShellTests()
        assessor.setUp()
        fixture.ns.update(
            node2shell_enabled=True,
            domains=["example.com"],
            assess_node2shell_exposure=assessor.assess,
        )
        headers = Message()
        headers["X-Node-Version"] = "v22.23.3"
        response = MagicMock()
        response.__enter__.return_value = response
        response.headers = headers
        response.read.return_value = b""
        response.getcode.return_value = 200
        response.geturl.return_value = "https://example.com/"
        opener = MagicMock()
        opener.open.return_value = response
        with patch.object(urllib.request, "build_opener", return_value=opener):
            result = fixture.ns["fetch_http_endpoint"](
                {"url": "https://example.com/", "port": 443, "scheme": "https"}
            )
        self.assertEqual(result["node2shell"]["assessment"], "potentially_affected")
        self.assertTrue(
            any(h["category"] == "Node2Shell Exposure" for h in fixture.hints)
        )
        with patch.object(
            urllib.request, "build_opener", side_effect=OSError("offline")
        ):
            result = fixture.ns["fetch_http_endpoint"](
                {"url": "https://example.com/", "port": 443, "scheme": "https"}
            )
        self.assertFalse(result["node2shell"]["checked"])
