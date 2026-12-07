"""Trusted launcher, not an agent implementation. Run only on disposable runners."""
import json, os, pathlib, subprocess, sys, tempfile
from urllib.parse import urlsplit


def config(workspace, base, model, key):
    url = urlsplit(base)
    if url.scheme != 'https' or not url.hostname or url.username or url.password or url.query or url.fragment:
        raise ValueError('Expected trusted HTTPS API base URL')
    if not model or not key:
        raise ValueError('Missing model or API key')
    return {'providers': {'custom': {'apiBase': base, 'apiKey': key, 'api': {'supportedApis': ['chat_completions'], 'preferredApi': 'chat_completions'}}},
            'modelPresets': {'development': {'provider': 'custom', 'model': model,
                                             'maxTokens': 4096, 'contextWindowTokens': 32768}},
            'agents': {'defaults': {'workspace': str(workspace), 'modelPreset': 'development',
                                    'fallbackModels': []}},
            'tools': {'restrictToWorkspace': True,
                      'exec': {'enable': True, 'sandbox': 'bwrap', 'maxRuntime': 120,
                               'maxRuntimeLimit': 120, 'idleTimeout': 60, 'idleAction': 'terminate'}}}


def main():
    missing = [name for name in ('OPENAI_API_KEY', 'OPENAI_BASE_URL', 'OPENAI_MODEL') if not os.environ.get(name)]
    if missing:
        raise SystemExit('Missing required API configuration: ' + ', '.join(missing))
    workspace = pathlib.Path(os.environ['WORKSPACE']).resolve()
    key = os.environ.pop('OPENAI_API_KEY')
    cfg = config(workspace, os.environ['OPENAI_BASE_URL'], os.environ['OPENAI_MODEL'], key)
    # Fresh HOME; keep the secret outside the candidate checkout. No inherited API or GitHub tokens.
    with tempfile.TemporaryDirectory(prefix='nanobot-home-') as home:
        directory = pathlib.Path(home)/'.nanobot'
        directory.mkdir(mode=0o700)
        path = directory/'config.json'
        fd = os.open(path, os.O_WRONLY|os.O_CREAT|os.O_EXCL, 0o600)
        with os.fdopen(fd, 'w') as f:
            json.dump(cfg, f)
        env = {'HOME': home, 'PATH': os.environ['PATH'], 'LANG': 'C.UTF-8',
               'PYTHONUNBUFFERED': '1'}
        # Fail closed if the runner cannot start bubblewrap. Never disable sandbox automatically.
        subprocess.run(['/usr/bin/bwrap','--unshare-user','--ro-bind','/usr','/usr',
                        '--ro-bind','/lib','/lib','--ro-bind','/lib64','/lib64',
                        '--','/usr/bin/true'], env=env, check=True, timeout=15)
        prompt = ('Read AGENTS.md, project/MISSION.md, project/ROADMAP.md, project/STATE.md and project/DECISIONS.md. Work on one actionable task. '
                  'Use file and shell tools to inspect, implement, run tests and fix failures. '
                  'Run bash project/check.sh and, for automation changes, /usr/bin/python3 -m unittest discover -s automation/tests -v. Record actual results and blockers. '
                  'Do not publish, spend money, start training, access secrets or change security controls. '
                  'Workflow and harness changes are allowed as proposals only. Update project/STATE.md.')
        subprocess.run(['nanobot','agent','-m',prompt], cwd=workspace, env=env,
                       check=True, timeout=900)

if __name__ == '__main__': main()
