"""Trusted publisher: data only. Never execute candidate code."""
import hashlib
import json
import pathlib
import sys
import agent
from export import validate, MAX_PATCH


def proposal_path(name):
    # Hash avoids aliasing between underscores and path separators.
    key = hashlib.sha256(name.encode()).hexdigest()[:16]
    return agent.PROPOSALS + key + '.json.txt'


def publish(src):
    source = pathlib.Path(src)
    if source.stat().st_size > MAX_PATCH:
        raise ValueError('proposal too large')
    data = json.loads(source.read_text(encoding='utf-8'))
    validate(data)
    # Preflight destination paths before any writes; reject file/directory conflicts.
    operations = []
    for name, content in data.items():
        if agent.controlled(name):
            target = agent.path_for(proposal_path(name), allow_proposals=True)
            content = json.dumps({'path': name, 'operation': 'delete' if content is None else 'replace', 'content': content}, indent=2) + '\n'
        else:
            target = agent.path_for(name)
        if target.exists() and not target.is_file():
            raise ValueError('destination is not a file')
        if any(p.exists() and not p.is_dir() for p in target.parents):
            raise ValueError('invalid parent')
        operations.append((target, content))
    targets = {p for p, _ in operations}
    if len(targets) != len(operations) or any(parent in targets for p in targets for parent in p.parents):
        raise ValueError('conflicting destinations')
    for target, content in operations:
        if content is None:
            target.unlink(missing_ok=True)
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(content.encode('utf-8'))


if __name__ == '__main__':
    publish(sys.argv[1])
