"""Optimizely regression tests; no additional Python dependencies required."""
import ast
import json
import shutil
import subprocess
import sys
import tempfile
import typing
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'connectivity-test-zone.sh'
SOURCE = SCRIPT.read_text().split('python3 - "$SUBS"', 1)[1].split("<<'PY'\n", 1)[1].rsplit('\nPY', 1)[0]
MODULE = ast.Module(body=[n for n in ast.parse(SOURCE).body if isinstance(n, ast.FunctionDef) and n.name in {'run_nuclei', 'normalize_nuclei_finding', 'add_nuclei_hints'}], type_ignores=[])


class OptimizelyTests(unittest.TestCase):
    def setUp(self):
        self.hints = []
        self.ns = {**vars(typing), 'json': json, 'sys': sys, 'subprocess': subprocess,
                   'tempfile': tempfile, 'nuclei_enabled': True,
                   'nuclei_severities': 'info,high', 'nuclei_templates': 'templates/optimizely/',
                   'green_color': '', 'reset_color': '',
                   'append_hint': lambda **kw: self.hints.append(kw)}
        exec(compile(MODULE, str(SCRIPT), 'exec'), self.ns)

    def test_headless_flag_and_timeout(self):
        for enabled in (False, True):
            with self.subTest(enabled=enabled), tempfile.TemporaryDirectory() as directory:
                self.ns.update(nuclei_headless=enabled, nmap_tmpdir=Path(directory))
                with patch.object(subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, '', '')) as run:
                    self.ns['run_nuclei'](['https://example.test'])
                self.assertEqual('-headless' in run.call_args.args[0], enabled)
                self.assertEqual(run.call_args.kwargs['timeout'], 300 if enabled else 120)
                self.assertIn('templates/optimizely/', run.call_args.args[0])

    def test_inventory_and_indicator_hints(self):
        for template in (ROOT / 'templates/optimizely').glob('*.yaml'):
            template_id = template.stem
            self.ns['add_nuclei_hints']([{'template_id': template_id, 'severity': 'info', 'matched_at': 'https://example.test'}])
            hint = self.hints[-1]
            self.assertEqual(hint['severity_hint'], 'high' if 'indicators' in template_id else 'info')
            self.assertEqual(hint['category'], 'nuclei' if 'indicators' in template_id else 'inventory')
            self.assertIn('validation', hint['reason'])

    @unittest.skipUnless(shutil.which('ruby'), 'Ruby standard-library YAML parser unavailable')
    def test_yaml_and_required_fields(self):
        for path in (ROOT / 'templates/optimizely').glob('*.yaml'):
            with self.subTest(path=path.name):
                result = subprocess.run(['ruby', '-ryaml', '-rjson', '-e', 'puts JSON.generate(YAML.load_file(ARGV[0]))', str(path)], capture_output=True, text=True, check=True)
                template = json.loads(result.stdout)
                self.assertEqual(template['id'], path.stem)
                for field in ('name', 'author', 'severity', 'tags'):
                    self.assertIn(field, template['info'])
                self.assertEqual(template['info']['severity'], 'high' if 'indicators' in path.stem else 'info')
                self.assertTrue({'optimizely', 'supply-chain', 'inventory'} <= set(template['info']['tags'].split(',')))
                protocol = 'headless' if 'headless' in path.stem or 'self-hosted' in path.stem else 'http'
                request = template[protocol][0]
                self.assertTrue(request['matchers'])
                self.assertTrue(request['extractors'])
                self.assertIn('steps' if protocol == 'headless' else 'path', request)

    @unittest.skipUnless(shutil.which('node') and shutil.which('ruby'), 'Node/Ruby unavailable')
    def test_early_request_hook(self):
        path = ROOT / 'templates/optimizely/optimizely-headless.yaml'
        result = subprocess.run(['ruby', '-ryaml', '-rjson', '-e',
                                 'puts JSON.generate(YAML.load_file(ARGV[0]))', str(path)],
                                capture_output=True, text=True, check=True)
        steps = json.loads(result.stdout)['headless'][0]['steps']
        hook = steps[0]['args']['code']
        collect = steps[-1]['args']['code']
        javascript = """
            global.window = global;
            global.location = {href: 'https://example.test/'};
            global.Request = class {};
            global.XMLHttpRequest = class {open() {}};
            global.PerformanceObserver = class {observe() {}};
            global.fetch = () => Promise.resolve();
            global.document = {querySelectorAll: () => [
                {src: 'https://cdn.optimizely.com/js/123.js'}
            ]};
            global.performance = {getEntriesByType: () => []};
        """
        javascript += 'const hook = eval(' + json.dumps(hook) + ');'
        javascript += 'if (typeof hook !== "function") throw Error("Invalid hook");'
        javascript += 'fetch("https://example.icu/beacon");'
        javascript += 'const evidence = JSON.parse((' + collect + ')());'
        javascript += """
            if (!evidence.inventory || evidence.selfHosted ||
                evidence.indicators[0] !== 'https://example.icu/beacon') {
                throw Error(JSON.stringify(evidence));
            }
        """
        result = subprocess.run(['node', '-e', javascript], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)

    @unittest.skipUnless(shutil.which('nuclei'), 'Nuclei unavailable')
    def test_nuclei_validation(self):
        result = subprocess.run(['nuclei', '-validate', '-headless', '-duc', '-t', str(ROOT / 'templates/optimizely')], capture_output=True, text=True, timeout=90)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == '__main__':
    unittest.main()
