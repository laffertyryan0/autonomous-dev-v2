import json
import os
from unittest.mock import patch
import pathlib
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import agent
import export
import publish
from run_opencode import AGENT_TIMEOUT_SECONDS, TIMEOUT_EXIT, config, main as launch


class Controls(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.old = agent.ROOT
        agent.ROOT = pathlib.Path(self.tmp.name)

    def tearDown(self):
        agent.ROOT = self.old
        self.tmp.cleanup()

    def apply(self, data):
        p = agent.ROOT / 'input.json'
        p.write_text(json.dumps(data))
        publish.publish(p)

    def test_paths(self):
        for p in ['../bad', '/etc/passwd', '.git/config', 'src/.env', 'src//a', 'src/./a', 'docs/workflow-proposals/evil.txt']:
            with self.subTest(p=p), self.assertRaises(ValueError):
                agent.path_for(p)

    def test_opencode_config(self):
        c = config('https://example.com/v1', 'amazon/ergo-1.0')
        self.assertEqual(c['model'], 'development/coder')
        p = c['providers']['development']
        self.assertEqual(p['package'], '@opencode/ai/providers/openai-compatible')
        self.assertEqual(p['settings']['apiKey'], '{env:OPENAI_API_KEY}')
        self.assertEqual(p['models']['coder']['modelID'], 'amazon/ergo-1.0')
        self.assertTrue(p['models']['coder']['capabilities']['tools'])
        self.assertEqual(p['models']['coder']['limit']['context'], 131072)
        self.assertTrue(c['compaction']['auto'])
        self.assertEqual(config('https://example.com/v1', 'm', 1000000, 16384)['providers']['development']['models']['coder']['limit']['context'], 1000000)
        for bad in ['http://example.com', 'https://example.com/v1/chat/completions', 'https://user:pass@example.com']:
            with self.assertRaises(ValueError):
                config(bad, 'model')
        with self.assertRaises(ValueError):
            config('https://example.com', 'm', 1024, 4096)

    def test_launcher_isolates_credentials_and_uses_pinned_image(self):
        (agent.ROOT / '.git').mkdir()
        environment = {'WORKSPACE': str(agent.ROOT), 'OPENAI_API_KEY': 'dummy-key',
                       'OPENAI_BASE_URL': 'https://example.com/v1', 'OPENAI_MODEL': 'provider/model',
                       'GH_TOKEN': 'never-pass', 'TINKER_API_KEY': 'never-pass', 'PATH': '/usr/bin'}
        with patch.dict(os.environ, environment, clear=True), patch('run_opencode.subprocess.run') as run:
            launch()
        self.assertEqual(run.call_count, 2)
        call = run.call_args_list[0]
        cmd = call.args[0]
        self.assertIn('autonomous-opencode:2.4.5', cmd)
        self.assertIn('--cap-drop=ALL', cmd)
        self.assertNotIn('dummy-key', ' '.join(cmd))
        self.assertNotIn('GH_TOKEN', call.kwargs['env'])
        self.assertNotIn('TINKER_API_KEY', call.kwargs['env'])
        self.assertIn('readonly', ' '.join(cmd))
        self.assertIsNone(call.kwargs['timeout'])
        self.assertEqual(call.kwargs['timeout'], AGENT_TIMEOUT_SECONDS)
        self.assertEqual(run.call_args_list[1].args[0][:3], ['docker', 'rm', '-f'])

    def test_timeout_stops_container_before_allowing_recovery(self):
        (agent.ROOT / '.git').mkdir()
        environment = {'WORKSPACE': str(agent.ROOT), 'OPENAI_API_KEY': 'dummy-key',
                       'OPENAI_BASE_URL': 'https://example.com/v1', 'OPENAI_MODEL': 'provider/model',
                       'AGENT_TIMEOUT_SECONDS': '19800'}
        for cleanup_status, expected in [(0, TIMEOUT_EXIT), (1, 1)]:
            with self.subTest(cleanup_status=cleanup_status), patch.dict(os.environ, environment, clear=True), patch('run_opencode.subprocess.run') as run:
                run.side_effect = [subprocess.TimeoutExpired(['docker', 'run'], 19800),
                                   subprocess.CompletedProcess(['docker', 'rm'], cleanup_status)]
                self.assertEqual(launch(), expected)
                self.assertEqual(run.call_args_list[0].kwargs['timeout'], 19800)
                self.assertEqual(run.call_args_list[1].args[0][:3], ['docker', 'rm', '-f'])

    def test_non_timeout_error_is_not_recoverable(self):
        (agent.ROOT / '.git').mkdir()
        environment = {'WORKSPACE': str(agent.ROOT), 'OPENAI_API_KEY': 'dummy-key',
                       'OPENAI_BASE_URL': 'https://example.com/v1', 'OPENAI_MODEL': 'provider/model'}
        with patch.dict(os.environ, environment, clear=True), patch('run_opencode.subprocess.run') as run:
            run.side_effect = [subprocess.CalledProcessError(2, ['docker', 'run']),
                               subprocess.CompletedProcess(['docker', 'rm'], 0)]
            with self.assertRaises(subprocess.CalledProcessError):
                launch()
            self.assertEqual(run.call_count, 2)

    def test_active_and_inert(self):
        self.apply({'.github/workflows/dev.yml': 'danger', 'src/a.py': 'ok', 'automation/agent.py': 'proposal'})
        self.assertFalse((agent.ROOT / '.github/workflows/dev.yml').exists())
        self.assertFalse((agent.ROOT / 'automation/agent.py').exists())
        self.assertEqual((agent.ROOT / 'src/a.py').read_text(), 'ok')
        text = (agent.ROOT / publish.proposal_path('.github/workflows/dev.yml')).read_text()
        self.assertEqual(json.loads(text)['content'], 'danger')

    def test_symlink(self):
        (agent.ROOT / 'src').symlink_to('/tmp', target_is_directory=True)
        with self.assertRaises(ValueError):
            agent.path_for('src/a.py')

    def test_delete(self):
        self.apply({'src/a.py': 'ok', 'AGENTS.md': 'new'})
        (agent.ROOT / 'AGENTS.md').write_text('original')
        self.apply({'src/a.py': None, 'AGENTS.md': None})
        self.assertFalse((agent.ROOT / 'src/a.py').exists())
        self.assertEqual((agent.ROOT / 'AGENTS.md').read_text(), 'original')
        text = (agent.ROOT / publish.proposal_path('AGENTS.md')).read_text()
        self.assertEqual(json.loads(text)['operation'], 'delete')

    def test_conflicting_destinations(self):
        with self.assertRaises(ValueError):
            self.apply({'src/a': 'file', 'src/a/b': 'other'})
        self.assertFalse((agent.ROOT / 'src/a').exists())

    def test_export_roundtrip(self):
        with tempfile.TemporaryDirectory() as baseline:
            b = pathlib.Path(baseline)
            subprocess.run(['git', 'init', '-q', baseline], check=True)
            (b / 'src').mkdir()
            (b / 'src/old.py').write_text('old')
            (b / 'src/unchanged.py').write_text('same')
            subprocess.run(['git', '-C', baseline, 'add', '.'], check=True)
            (agent.ROOT / 'src').mkdir()
            (agent.ROOT / 'src/new.py').write_text('new')
            (agent.ROOT / 'src/unchanged.py').write_text('same')
            out = b / 'out.json'
            export.export(out, b)
            self.assertEqual(json.loads(out.read_text()), {'src/new.py': 'new', 'src/old.py': None})

    def test_reject_binary_and_large(self):
        for content in ['\x00', 'x' * (agent.MAX_FILE + 1)]:
            with self.assertRaises(ValueError):
                self.apply({'src/a.py': content})


if __name__ == '__main__':
    unittest.main()
