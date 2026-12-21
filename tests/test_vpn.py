"""Run with python3 -m unittest discover -s tests -v; no network required."""

import ast
import subprocess
import tempfile
import typing
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

SCRIPT = Path(__file__).resolve().parents[1] / "connectivity-test-zone.sh"
SOURCE = (
    SCRIPT.read_text()
    .split('python3 - "$SUBS"', 1)[1]
    .split("<<'PY'\n", 1)[1]
    .rsplit("\nPY", 1)[0]
)
FUNCTIONS = {
    "add_exposure_hints",
    "add_vpn_hints",
    "default_vpn_result",
    "scan_vpn",
    "script_entries",
    "service_from_port",
}
CONSTANTS = {"SERVICE_EXPOSURE_HINTS", "VPN_UDP_PORTS"}
MODULE = ast.Module(
    body=[
        node
        for node in ast.parse(SOURCE).body
        if (isinstance(node, ast.FunctionDef) and node.name in FUNCTIONS)
        or (
            isinstance(node, ast.Assign)
            and isinstance(node.targets[0], ast.Name)
            and node.targets[0].id in CONSTANTS
        )
    ],
    type_ignores=[],
)
XML = """<nmaprun><host><ports>
<port protocol="udp" portid="4500"><state state="closed" reason="port-unreach"/></port>
<port protocol="udp" portid="1701"><state state="open|filtered" reason="no-response"/>
<service name="L2TP" conf="3"/></port>
<port protocol="udp" portid="500"><state state="open" reason="udp-response"/>
<service name="isakmp" conf="3"/></port>
</ports></host></nmaprun>"""


class VpnTests(unittest.TestCase):
    def setUp(self):
        tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(tmpdir.cleanup)
        self.hints = []
        self.ns = {
            **vars(typing),
            "ET": ET,
            "subprocess": subprocess,
            "tempfile": tempfile,
            "nmap_tmpdir": Path(tmpdir.name),
            "effective_nmap_timeout_seconds": 60,
            "service_version_enabled": False,
            "nse_enabled": False,
            "nse_scripts": "default,safe",
            "vpn_enabled": True,
            "append_hint": lambda **kwargs: self.hints.append(kwargs),
        }
        exec(compile(MODULE, str(SCRIPT), "exec"), self.ns)  # noqa: S102 - embedded fn

    def scan(self, xml=XML, returncode=0, stderr=""):
        def fake_run(cmd, **_kwargs):
            self.cmd = cmd
            Path(cmd[cmd.index("-oX") + 1]).write_text(xml)
            return SimpleNamespace(returncode=returncode, stderr=stderr)

        with mock.patch.object(subprocess, "run", fake_run):
            return self.ns["scan_vpn"]("vpn.example.com")

    def test_disabled_does_not_scan(self):
        self.ns["vpn_enabled"] = False
        with mock.patch.object(subprocess, "run") as run:
            result = self.ns["scan_vpn"]("vpn.example.com")
        run.assert_not_called()
        self.assertFalse(result["checked"])

    def test_udp_states_are_preserved(self):
        result = self.scan()
        self.assertIn("-sU", self.cmd)
        self.assertEqual(self.cmd[self.cmd.index("-p") + 1], "500,1701,4500")
        self.assertEqual(
            [(e["port"], e["protocol"], e["state"]) for e in result["udp_ports"]],
            [
                (500, "udp", "open"),
                (1701, "udp", "open|filtered"),
                (4500, "udp", "closed"),
            ],
        )
        self.assertEqual(result["errors"], [])

    def test_only_confirmed_open_ports_add_hints(self):
        self.ns["add_vpn_hints"]("vpn.example.com", self.scan())
        self.assertEqual([hint["port"] for hint in self.hints], [500])
        self.assertEqual(self.hints[0]["category"], "vpn")

    def test_failures_are_reported(self):
        result = self.scan(returncode=1, stderr="requires root privileges")
        self.assertIn("requires root privileges", result["errors"][0])
        self.assertTrue(self.scan(xml="")["errors"])
        self.assertTrue(self.scan(xml="<nmaprun/>")["errors"])
        with mock.patch.object(
            subprocess, "run", side_effect=subprocess.TimeoutExpired("nmap", 70)
        ):
            result = self.ns["scan_vpn"]("vpn.example.com")
        self.assertIn("timed out", result["errors"][0])

    def test_pptp_is_a_default_port_with_a_hint(self):
        ports = SCRIPT.read_text().split('\nPORTS="', 1)[1].split('"', 1)[0]
        self.assertIn("1723", ports.split(","))
        self.ns["add_exposure_hints"]("vpn.example.com", [1723])
        self.assertEqual(self.hints[0]["category"], "vpn")


if __name__ == "__main__":
    unittest.main()
