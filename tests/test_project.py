"""Minimal template check; replace or extend with domain tests."""
import pathlib
import unittest


class ProjectBootstrap(unittest.TestCase):
    def test_project_handoff_exists(self):
        root = pathlib.Path(__file__).resolve().parents[1]
        for name in ('MISSION.md', 'ROADMAP.md', 'STATE.md', 'DECISIONS.md', 'check.sh'):
            self.assertTrue((root / 'project' / name).is_file(), name)
