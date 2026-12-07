import json
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import pr_summary


class PRSummary(unittest.TestCase):
    def test_collect_and_render(self):
        with tempfile.TemporaryDirectory() as root:
            root = pathlib.Path(root)
            (root / pr_summary.NOTE).write_text(json.dumps({'summary': 'Added typed DSL', 'tests': 'Ran 8 tests', 'ignored': 'x'}))
            dest = root / 'notes.json'
            pr_summary.collect(root, dest)
            notes = pr_summary.load_notes(dest)
            self.assertEqual(notes, {'summary': 'Added typed DSL', 'tests': 'Ran 8 tests'})
            body = pr_summary.render(notes, ' src/dsl.py | 8 ++++++++')
            for text in ('Added typed DSL', 'Ran 8 tests', 'Independent verification', 'src/dsl.py', 'Next steps'):
                self.assertIn(text, body)

    def test_fallback_and_symlink(self):
        with tempfile.TemporaryDirectory() as root:
            root = pathlib.Path(root)
            p = root / pr_summary.NOTE
            self.assertEqual(pr_summary.load_notes(p), {})
            p.write_text('not json')
            self.assertEqual(pr_summary.load_notes(p), {})
            p.unlink()
            p.symlink_to('/etc/passwd')
            self.assertEqual(pr_summary.load_notes(p), {})
            self.assertIn('No agent summary', pr_summary.render({}, ' src/x.py | 1 +'))

    def test_bounded_and_escaped(self):
        with tempfile.TemporaryDirectory() as root:
            p = pathlib.Path(root) / 'notes.json'
            p.write_text(json.dumps({'summary': 'x' * 2000, 'tests': 42}))
            self.assertEqual(len(pr_summary.load_notes(p)['summary']), 1500)
            self.assertNotIn('tests', pr_summary.load_notes(p))
            p.write_text('x' * 16001)
            self.assertEqual(pr_summary.load_notes(p), {})
        text = pr_summary.safe_text('![x](https://example.com) @owner <img>\n## Fake')
        self.assertNotIn('@owner', text)
        self.assertNotIn('<img>', text)
        self.assertNotIn('https://', text)
        self.assertNotIn('\n', text)
        self.assertIn(r'\!', text)
