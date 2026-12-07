"""Trusted OpenCode v2 launcher. The only mounted checkout is the disposable candidate."""
import json
import os
import pathlib
import subprocess
import tempfile
import uuid
from urllib.parse import urlsplit

IMAGE = 'autonomous-opencode:2.4.5'
AGENT_TIMEOUT_SECONDS = None  # no launcher deadline by default
TIMEOUT_EXIT = 124
PROMPT = ('Read AGENTS.md and project/{MISSION,ROADMAP,STATE,DECISIONS}.md. '
          'Select a coherent actionable development milestone and implement it using file and shell tools now. '
          'Do not just plan or announce future changes. Work incrementally. '
          'Make useful incremental changes, run tests early, and record progress so work can resume across sessions. '
          'Owner deployment checks and unavailable training credentials do not block local code development. '
          'Run bash project/check.sh and for automation changes python3 -m unittest discover -s automation/tests -v. '
          'Fix failures, update project/STATE.md with actual results and next task, and inspect git status --short. '
          'Before finishing, write .agent-pr-summary.json at the workspace root using a JSON object with string fields '
          'summary (what and why), changes (main implementation details), tests (actual commands and results), '
          'risks (limitations and review priorities), next_steps (remaining work). '
          'Keep each field concise and factual; no secrets. This is PR metadata, not a source change. '
          'Never publish, access secrets, start live training, or authorize spending. '
          'Changes to automation are inert proposals for owner promotion.')


def config(base, model, context=131072, output=16384):
    url = urlsplit(base)
    if url.scheme != 'https' or not url.hostname or url.username or url.password or url.query or url.fragment:
        raise ValueError('Expected trusted HTTPS API base URL')
    if url.path.rstrip('/').endswith('/chat/completions'):
        raise ValueError('Use the API base URL, not the chat/completions resource')
    if not model.strip() or any(c.isspace() for c in model):
        raise ValueError('Expected exact model ID')
    if not 0 < output < context:
        raise ValueError('Expected 0 < output tokens < context tokens')
    rules = [{'action': '*', 'resource': '*', 'effect': 'allow'}]
    for action, resource in [('external_directory', '*'), ('shell', 'git push *'),
                             ('shell', 'gh *'), ('question', '*'), ('websearch', '*'),
                             ('webfetch', '*'), ('generate_image', '*')]:
        rules.append({'action': action, 'resource': resource, 'effect': 'deny'})
    return {'model': 'development/coder', 'default_agent': 'build', 'update': 'disable',
            'providers': {'development': {'name': 'Development API',
                'package': '@opencode/ai/providers/openai-compatible',
                'settings': {'baseURL': base.rstrip('/'), 'apiKey': '{env:OPENAI_API_KEY}'},
                'models': {'coder': {'modelID': model, 'capabilities': {'tools': True,
                    'input': ['text'], 'output': ['text']},
                    'limit': {'context': context, 'output': output}}}}},
            'policies': [{'action': 'provider.use', 'resource': '*', 'effect': 'deny'},
                         {'action': 'provider.use', 'resource': 'development', 'effect': 'allow'}],
            'permissions': rules, 'compaction': {'auto': True},
            'tool_output': {'max_lines': 1000, 'max_bytes': 24000}}


def main():
    required = ('OPENAI_API_KEY', 'OPENAI_BASE_URL', 'OPENAI_MODEL', 'WORKSPACE')
    missing = [name for name in required if not os.environ.get(name)]
    if missing:
        raise SystemExit('Missing required configuration: ' + ', '.join(missing))
    workspace = pathlib.Path(os.environ['WORKSPACE']).resolve(strict=True)
    if not (workspace / '.git').is_dir():
        raise SystemExit('Expected disposable candidate Git checkout')
    cfg = config(os.environ['OPENAI_BASE_URL'], os.environ['OPENAI_MODEL'],
                 int(os.environ.get('OPENAI_CONTEXT_TOKENS') or '131072'),
                 int(os.environ.get('OPENAI_OUTPUT_TOKENS') or '16384'))
    raw_timeout = os.environ.get('AGENT_TIMEOUT_SECONDS', '').strip()
    timeout = int(raw_timeout) if raw_timeout else AGENT_TIMEOUT_SECONDS
    if timeout is not None and timeout <= 0:
        raise ValueError('Optional AGENT_TIMEOUT_SECONDS must be a positive integer')
    prompt = PROMPT
    if os.environ.get('AGENT_FEEDBACK_FILE'):
        prompt = pathlib.Path(os.environ['AGENT_FEEDBACK_FILE']).read_text(encoding='utf-8')
        if len(prompt) > 150000:
            raise ValueError('feedback prompt too large')
    name = 'autonomous-opencode-' + uuid.uuid4().hex[:12]
    with tempfile.TemporaryDirectory(prefix='opencode-config-') as directory:
        path = pathlib.Path(directory) / 'opencode.json'
        path.write_text(json.dumps(cfg), encoding='utf-8')
        path.chmod(0o644)  # no secret in file; key resolved from container env
        cmd = ['docker', 'run', '--rm', '--init', '--name', name,
               '--user', f'{os.getuid()}:{os.getgid()}', '--cap-drop=ALL',
               '--security-opt=no-new-privileges', '--pids-limit=512', '--memory=5g',
               '--mount', f'type=bind,src={workspace},dst=/workspace',
               '--mount', f'type=bind,src={path},dst=/etc/opencode/opencode.json,readonly',
               '--workdir', '/workspace', '-e', 'OPENAI_API_KEY',
               '-e', 'HOME=/tmp/opencode-home', '-e', 'CI=true', IMAGE,
               'bash', '-c', 'mkdir -p "$HOME"; exec opencode run --standalone --model development/coder --agent build "$1"',
               'opencode-launch', prompt]
        # The key is passed by name, not as a CLI argument. It IS accessible to shell tools.
        # The container has no runner mount, Docker socket, GH token or training credentials.
        env = {k: os.environ[k] for k in ('PATH', 'HOME', 'OPENAI_API_KEY') if k in os.environ}
        timed_out = False
        try:
            subprocess.run(cmd, env=env, check=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            print(f'::warning::OpenCode exceeded {timeout // 60 if timeout is not None else "configured"} minutes. Stopping container; incomplete changes will not be published.', flush=True)
        finally:
            cleanup = subprocess.run(['docker', 'rm', '-f', name], env=env,
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30, check=False)
        if timed_out:
            # Only permit recovery after successful container removal. Fail closed
            # if Docker cannot confirm that the agent is no longer writing files.
            if cleanup.returncode != 0:
                print('::error::Container removal not confirmed; refusing recovery.', flush=True)
                return 1
            return TIMEOUT_EXIT
        return 0


if __name__ == '__main__':
    raise SystemExit(main())
