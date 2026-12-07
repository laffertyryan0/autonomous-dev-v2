import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import pr_feedback as f


class FeedbackTests(unittest.TestCase):
    def event(self):
        return {'action': 'created', 'issue': {'state': 'open', 'pull_request': {}, 'number': 5},
                'repository': {'owner': {'id': 10}, 'default_branch': 'main'},
                'comment': {'body': '@agent fix the parser', 'user': {'id': 10, 'type': 'User', 'login': 'owner'}}}

    def pr(self):
        return {'state': 'open', 'merged': False,
                'head': {'ref': 'agent/12-1', 'sha': 'a'*40, 'repo': {'full_name': 'owner/repo'}},
                'base': {'ref': 'main', 'repo': {'full_name': 'owner/repo'}}}

    def test_parse_commands(self):
        for mode in ['ask', 'review', 'test', 'status', 'retry']:
            self.assertEqual(f.parse('@agent '+mode+'\nexplanation')[0], mode)
        self.assertEqual(f.parse('@agent add tests')[0], 'revise')
        for invalid in ['agent fix', '@agentx fix', '@agent', 'quote @agent fix', '@agent ' + 'x'*12001]:
            self.assertIsNone(f.parse(invalid))

    def test_authorization(self):
        e = self.event()
        e['issue']['pull_request'] = {'url': 'x'}
        self.assertTrue(f.authorized(e))
        e['comment']['user']['id'] = 11
        self.assertFalse(f.authorized(e))
        e['comment']['user'].update(id=10, type='Bot')
        self.assertFalse(f.authorized(e))
        e['comment']['user']['type'] = 'User'
        e['action'] = 'edited'
        self.assertFalse(f.authorized(e))
        e['action'] = 'created'
        e['issue'].pop('pull_request')
        self.assertFalse(f.authorized(e))

    def test_branch_policy(self):
        p = self.pr()
        self.assertTrue(f.eligible(p, 'owner/repo', 'main'))
        for branch in ['main', 'agent/anything', 'agent/1-1\n', 'agent/1-1/other']:
            p['head']['ref'] = branch
            self.assertFalse(f.eligible(p, 'owner/repo', 'main'))
        p = self.pr(); p['head']['repo']['full_name'] = 'other/repo'
        self.assertFalse(f.eligible(p, 'owner/repo', 'main'))
        p = self.pr(); p['state'] = 'closed'
        self.assertFalse(f.eligible(p, 'owner/repo', 'main'))

    def test_stale_head(self):
        with patch.dict(os.environ, {'GITHUB_REPOSITORY': 'owner/repo'}), patch.object(f, 'api', return_value=self.pr()):
            f.assert_current(5, 'agent/12-1', 'a'*40, 'main')
            with self.assertRaises(SystemExit):
                f.assert_current(5, 'agent/12-1', 'b'*40, 'main')

    def test_prompt_and_gate(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d); e = self.event(); e['issue']['pull_request'] = {'url': 'x'}
            (root/'event').write_text(json.dumps(e))
            with patch.dict(os.environ, {'GITHUB_REPOSITORY': 'owner/repo', 'GITHUB_OUTPUT': str(root/'out')}), patch.object(f, 'api', return_value=self.pr()), patch.object(f.subprocess, 'check_output', side_effect=[json.dumps({'comments': [{'author': {'login':'other'}, 'body':'untrusted'}, {'author': {'login':'owner'}, 'authorAssociation':'OWNER', 'body':'earlier request'}]}), 'diff text']):
                f.gate(root/'event', root/'prompt')
            self.assertIn('accepted=true', (root/'out').read_text())
            p = (root/'prompt').read_text(); self.assertIn('fix the parser', p); self.assertIn('earlier request', p); self.assertNotIn('"untrusted"', p)

    def test_read_only_discards_edits(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            def fake_export(dest, baseline):
                dest.write_text(json.dumps({'src/a.py': 'changed'}))
            for mode, changed in [('ask', False), ('review', False), ('test', False), ('status', False), ('revise', True), ('retry', True)]:
                (root/'out').write_text('')
                with patch.dict(os.environ, {'MODE': mode, 'GITHUB_OUTPUT': str(root/'out')}), patch('export.export', side_effect=fake_export):
                    f.export_revision(root, root/'proposal')
                self.assertEqual(bool(json.loads((root/'proposal').read_text())), changed)
                self.assertIn('changed=' + str(changed).lower(), (root/'out').read_text())

    def test_reply(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d); (root/'notes').write_text(json.dumps({'summary': '@agent hello <img>', 'tests': '2 passed'}))
            env = {'MODE': 'revise', 'PROPOSED': 'success', 'VERIFIED': 'failure', 'PUBLISHED': 'skipped', 'CHANGED': 'true', 'GITHUB_SERVER_URL': 'https://github.com', 'GITHUB_REPOSITORY': 'owner/repo', 'GITHUB_RUN_ID': '123'}
            with patch.dict(os.environ, env):
                f.reply(root/'notes', root/'reply')
            text = (root/'reply').read_text(); self.assertIn('not confirmed published', text); self.assertNotIn('@agent hello', text); self.assertNotIn('<img>', text)
            with patch.dict(os.environ, dict(env, MODE='ask', CHANGED='false', DISCARDED='true')):
                f.reply(root/'notes', root/'reply')
            self.assertIn('discarded', (root/'reply').read_text())


if __name__ == '__main__':
    unittest.main()
