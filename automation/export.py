"""Export bounded text changes, including deletions, relative to trusted baseline."""
import json
import os
import pathlib
import subprocess
import sys
import agent

MAX_CHANGES = 40
MAX_PATCH = 750_000
SKIP_DIRS = {'.git', '__pycache__', '.venv', 'node_modules', 'memory', 'sessions', 'skills', 'workflow-proposals', 'dist', 'build'}


def validate(data):
    if not isinstance(data, dict) or len(data) > MAX_CHANGES:
        raise ValueError('invalid change count')
    for name, content in data.items():
        agent.path_for(name)
        if content is not None and (not isinstance(content, str) or len(content.encode('utf-8')) > agent.MAX_FILE or '\x00' in content):
            raise ValueError('invalid text content')
    if len(json.dumps(data).encode()) > MAX_PATCH:
        raise ValueError('proposal too large')


def export(dest, baseline=None):
    baseline = pathlib.Path(baseline or pathlib.Path(__file__).resolve().parents[1])
    tracked = set(subprocess.check_output(['git', '-C', str(baseline), 'ls-files', '-z']).decode().split('\0')) - {''}
    data = {}
    for root, dirs, files in os.walk(agent.ROOT, followlinks=False):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS and (not d.startswith('.') or d == '.github')]
        for d in dirs:
            if (pathlib.Path(root) / d).is_symlink():
                raise ValueError('candidate symlink directory')
        for filename in files:
            p = pathlib.Path(root) / filename
            name = p.relative_to(agent.ROOT).as_posix()
            try:
                agent.path_for(name)
            except ValueError:
                if p.is_symlink():
                    raise
                continue
            if not p.is_file():
                raise ValueError('candidate is not regular file')
            old = baseline / name
            if name in tracked and old.is_file() and old.read_bytes() == p.read_bytes():
                continue
            if p.stat().st_size > agent.MAX_FILE:
                raise ValueError('file too large: ' + name)
            data[name] = p.read_bytes().decode('utf-8')
    for name in tracked:
        try:
            p = agent.path_for(name)
        except ValueError:
            continue
        if not p.exists():
            data[name] = None
    validate(data)
    pathlib.Path(dest).write_text(json.dumps(data), encoding='utf-8')


if __name__ == '__main__':
    export(sys.argv[1])
