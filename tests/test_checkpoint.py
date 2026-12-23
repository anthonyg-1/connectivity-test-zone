"""Run with python3 -m unittest discover -s tests -v; no network required.

End-to-end: runs the real script with stand-in subfinder and nmap on PATH.
"""

import ast
import contextlib
import http.client
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import typing
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "connectivity-test-zone.sh"

FAKE_SUBFINDER = """#!/bin/bash
while [ $# -gt 0 ]; do [ "$1" = "-o" ] && : > "$2"; shift; done
exit 0
"""

# Writes nmap XML whose port number is not an integer, so parsing it raises
# inside the per-target scan; the run must record the error and continue.
FAKE_NMAP_BAD_XML = """#!/bin/bash
while [ $# -gt 0 ]; do
  if [ "$1" = "-oX" ]; then
    cat > "$2" <<'XML'
<?xml version="1.0"?><nmaprun><host><ports>
<port protocol="tcp" portid="not-a-number"><state state="open"/></port>
</ports></host></nmaprun>
XML
  fi
  shift
done
exit 0
"""


@unittest.skipUnless(shutil.which("jq"), "jq is required by the script")
class CheckpointTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        bin_dir = self.tmp / "bin"
        bin_dir.mkdir()
        for name, body in (("subfinder", FAKE_SUBFINDER), ("nmap", FAKE_NMAP_BAD_XML)):
            path = bin_dir / name
            path.write_text(body)
            path.chmod(0o755)
        self.env = {**os.environ, "PATH": f"{bin_dir}:{os.environ['PATH']}"}
        self.out = self.tmp / "out"
        self.targets = self.tmp / "targets.txt"
        # .invalid never resolves; localhost resolves and hits the bad nmap XML.
        self.targets.write_text("a.invalid\nlocalhost\nb.invalid\n")
        self.checkpoint = self.out / "connectivity-results.checkpoint.jsonl"

    def run_script(self, *extra):
        return subprocess.run(
            [str(SCRIPT), "-df", str(self.targets), "-p", "80", "-oj", "-od", str(self.out), *extra],
            env=self.env,
            capture_output=True,
            text=True,
            timeout=120,
        )

    def results(self):
        data = json.loads((self.out / "connectivity-results.json").read_text())
        return {item["target"]: item for item in data["results"]}

    def test_run_completes_and_checkpoints_every_target(self):
        proc = self.run_script()
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(set(self.results()), {"a.invalid", "localhost", "b.invalid"})
        lines = self.checkpoint.read_text().splitlines()
        self.assertEqual(sorted(json.loads(line)["target"] for line in lines),
                         ["a.invalid", "b.invalid", "localhost"])

    def test_resume_reuses_checkpoint_and_tolerates_torn_line(self):
        self.out.mkdir()
        saved = {
            "target": "a.invalid",
            "result": {"target": "a.invalid", "resolved": False, "marker": "from-checkpoint"},
            "hints": [{"target": "a.invalid", "category": "Saved Hint"}],
            "actionable": [],
            "http_urls": [],
        }
        # A crash mid-write can leave a partial last line; it must be ignored.
        self.checkpoint.write_text(json.dumps(saved) + "\n" + '{"target": "localh')
        proc = self.run_script("--resume")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("a.invalid (from checkpoint)", proc.stderr)
        self.assertIn("Testing localhost", proc.stderr)
        self.assertEqual(self.results()["a.invalid"]["marker"], "from-checkpoint")
        data = json.loads((self.out / "connectivity-results.json").read_text())
        self.assertIn("Saved Hint", {h.get("category") for h in data["prioritization_hints"]})

    def test_fresh_run_replaces_old_checkpoint(self):
        self.out.mkdir()
        self.checkpoint.write_text(json.dumps({"target": "stale.invalid", "result": {}}) + "\n")
        proc = self.run_script()
        self.assertEqual(proc.returncode, 0, proc.stderr)
        targets = [json.loads(line)["target"] for line in self.checkpoint.read_text().splitlines()]
        self.assertNotIn("stale.invalid", targets)

    def test_resume_without_checkpoint_location_fails(self):
        proc = subprocess.run(
            [str(SCRIPT), "-df", str(self.targets), "--resume"],
            env=self.env, capture_output=True, text=True, timeout=60,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("--resume needs", proc.stderr)


FUNCTIONS = {"scan_all_targets", "failed_target_result", "write_checkpoint"}


def load_functions(namespace):
    source = (
        SCRIPT.read_text()
        .split('python3 - "$SUBS"', 1)[1]
        .split("<<'PY'\n", 1)[1]
        .rsplit("\nPY", 1)[0]
    )
    tree = ast.parse(source)
    module = ast.Module(
        body=[n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name in FUNCTIONS],
        type_ignores=[],
    )
    exec(compile(module, str(SCRIPT), "exec"), namespace)  # noqa: S102 - embedded fns


class CrashGuardTests(unittest.TestCase):
    def setUp(self):
        self.ns = {
            **vars(typing), "json": json, "os": os, "sys": sys,
            "green_color": "", "reset_color": "",
            "results": [], "prioritization_hints": [], "actionable_findings": [],
            "http_endpoint_urls": [], "rate_delay": lambda: None,
            "default_vpn_result": dict, "default_waf_result": dict,
            "default_http_result": dict,
        }
        load_functions(self.ns)

    def fake_scan(self, target):
        self.ns["prioritization_hints"].append({"target": target})
        self.ns["http_endpoint_urls"].append(f"http://{target}")
        if target == "boom":
            raise http.client.BadStatusLine("220 smtp.example.com")
        return {"target": target, "resolved": True}

    def test_exception_is_recorded_and_partial_state_rolled_back(self):
        self.ns["scan_target"] = self.fake_scan
        path = Path(tempfile.mkdtemp()) / "cp.jsonl"
        self.addCleanup(shutil.rmtree, path.parent, ignore_errors=True)
        with path.open("w") as handle, contextlib.redirect_stderr(io.StringIO()) as err:
            self.ns["scan_all_targets"](["ok1", "boom", "ok2"], {}, handle)
        self.assertEqual([r["target"] for r in self.ns["results"]], ["ok1", "boom", "ok2"])
        failed = self.ns["results"][1]
        self.assertIn("BadStatusLine", failed["scan_error"])
        self.assertIn("scan failed", err.getvalue())
        # The failed target's half-written hints and URLs are discarded.
        self.assertEqual([h["target"] for h in self.ns["prioritization_hints"]], ["ok1", "ok2"])
        self.assertEqual(self.ns["http_endpoint_urls"], ["http://ok1", "http://ok2"])
        records = [json.loads(line) for line in path.read_text().splitlines()]
        self.assertEqual([r["target"] for r in records], ["ok1", "boom", "ok2"])
        self.assertEqual(records[1]["hints"], [])

    def test_keyboard_interrupt_still_stops_the_run(self):
        def interrupt(target):
            raise KeyboardInterrupt
        self.ns["scan_target"] = interrupt
        with self.assertRaises(KeyboardInterrupt):
            self.ns["scan_all_targets"](["a"], {}, None)


if __name__ == "__main__":
    unittest.main()
