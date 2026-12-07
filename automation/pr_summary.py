"""Collect untrusted agent notes as data; build a PR body from the staged diff."""
import json
import os
import pathlib
import re
import stat
import subprocess
import sys

NOTE = '.agent-pr-summary.json'
FIELDS = ('summary', 'changes', 'tests', 'risks', 'next_steps')
MAX_BYTES = 16000
MAX_FIELD = 1500


def load_notes(path):
    """Missing/malformed notes must not prevent a valid proposal being published."""
    try:
        path = pathlib.Path(path)
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_BYTES:
            return {}
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as f:
            if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                return {}
            raw = f.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            return {}
        obj = json.loads(raw)
        if not isinstance(obj, dict):
            return {}
        return {k: v[:MAX_FIELD].strip() for k in FIELDS
                if isinstance((v := obj.get(k)), str) and v.strip()}
    except (OSError, ValueError, UnicodeError, RecursionError):
        return {}


def collect(workspace, dest):
    notes = load_notes(pathlib.Path(workspace) / NOTE)
    pathlib.Path(dest).write_text(json.dumps(notes), encoding='utf-8')


def safe_text(value):
    # Render notes as literal text (no links, images, mentions or HTML supplied by agent).
    value = ' '.join(value.split())
    value = ''.join(ch for ch in value if ch.isprintable())
    value = value.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;').replace('@', '&#64;')
    value = re.sub(r'([\\`*_{}\[\]()!#|~])', r'\\\1', value)
    # Disable bare URL autolinking in untrusted descriptions.
    return value.replace('://', ':&#47;&#47;')


def render(notes, diffstat):
    sections = ['## Summary', safe_text(notes.get('summary', 'No agent summary was supplied; see the staged change statistics below.'))]
    for key, heading, default in (
        ('changes', 'Implementation', 'See the Files changed tab.'),
        ('tests', 'Agent-reported tests', 'No local test details reported.'),
        ('risks', 'Risks and review notes', 'No risk assessment supplied; review the full diff.'),
        ('next_steps', 'Next steps', 'See project/STATE.md.'),
    ):
        sections.extend(['', '## ' + heading, safe_text(notes.get(key, default))])
    sections.extend(['', '## Independent verification',
                     'Passed the separate pre-publication verification job (automation unit tests and `bash project/check.sh`). PR-triggered CI is a separate check.',
                     '', '## Published changes (Git)', '',
                     *('    ' + line for line in diffstat.splitlines()),
                     '', 'Control-plane edits, if any, are inert JSON proposals under `docs/workflow-proposals/`. Review the full diff and merge only if acceptable. Agent notes are not independently verified.', ''])
    return '\n'.join(sections)


def build(notes_path, dest):
    stats = subprocess.check_output(['git', 'diff', '--cached', '--stat', '--no-color', '--no-ext-diff', '--no-renames'], text=True)
    pathlib.Path(dest).write_text(render(load_notes(notes_path), stats), encoding='utf-8')


if __name__ == '__main__':
    action, source, dest = sys.argv[1:]
    if action == 'collect':
        collect(source, dest)
    elif action == 'build':
        build(source, dest)
    else:
        raise SystemExit('expected collect or build')
