"""Trusted path policy for proposed text changes."""
import os
import pathlib
import re

ROOT = pathlib.Path(os.environ.get('WORKSPACE', '.')).resolve()
MAX_FILE = 96_000
ALLOWED = {'src', 'tests', 'docs', 'project', 'experiments', 'training', 'benchmarks', 'automation', '.github', 'rasp', 'scripts', 'app', 'lib', 'public'}
ROOT_FILES = {'README.md', 'AGENTS.md', 'LICENSE', 'pyproject.toml', '.gitignore', 'package.json', 'requirements.txt', 'requirements-dev.txt', 'Makefile', 'Dockerfile', 'Cargo.toml', 'go.mod', 'go.sum'}
PROPOSALS = 'docs/workflow-proposals/'


def controlled(name):
    return (name.startswith(('.github/', 'automation/')) or name in {'AGENTS.md', '.gitignore', 'docs/AUTOMATION.md'})


def path_for(name, *, allow_proposals=False):
    if not isinstance(name, str) or len(name) > 240:
        raise ValueError('invalid path')
    p = pathlib.PurePosixPath(name)
    if p.as_posix() != name or not p.parts or p.is_absolute() or '..' in p.parts or not re.fullmatch(r'[A-Za-z0-9_./+@-]+', name):
        raise ValueError('invalid path')
    if not (p.parts[0] in ALLOWED or name in ROOT_FILES):
        raise ValueError('path not allowed')
    if any(x.startswith('.') and x not in {'.github', '.gitignore', '.gitkeep'} for x in p.parts):
        raise ValueError('hidden path')
    if (name == PROPOSALS.rstrip('/') or name.startswith(PROPOSALS)) and not allow_proposals:
        raise ValueError('proposal directory is reserved for trusted publisher')
    q = ROOT / p
    if any(x.is_symlink() for x in [q, *q.parents] if x != ROOT and ROOT in x.parents):
        raise ValueError('symlink')
    return q
