# Autonomous Dev Template

Reusable AI-led development via OpenCode, scheduled GitHub Actions and human-reviewed pull requests. The template is itself a project that agents can improve. No project-specific code or training credentials are bundled.

## Bootstrap

1. Create a GitHub repository from these files (including `.github/`); use `main`. See `docs/AUTOMATION.md` for commands and owner settings. Keep the Autonomous development workflow disabled in the Actions UI until configured.
2. For a different project, fork the repo or use GitHub's template feature, then replace `project/MISSION.md`, `project/ROADMAP.md`, `project/STATE.md`, `project/DECISIONS.md`, `project/check.sh` and optionally this README. Add source/tests. Keep `AGENTS.md` generic.
3. Run `python3 -m unittest discover -s automation/tests -v` and `bash project/check.sh`.
4. Set branch protection, capped API credentials and repository variables as described in the runbook. Enable Actions, manually dispatch development, check the resulting PR, approve CI if needed, and merge only after review.

## Layout

- `AGENTS.md`: cross-agent operating contract; read this first.
- `project/`: project mission, roadmap, persistent state, owner decisions and test entry point.
- `automation/`: OpenCode launcher, export and trusted publication logic, generic tests.
- `.github/workflows/`: scheduled development, secret-free verification/CI, disabled paid-execution placeholder.
- `src/`, `tests/`: domain code/tests.
- `docs/AUTOMATION.md`: deployment and control-plane maintenance.

A normal PR may change project files. Workflow/harness/control changes are converted to inert review artifacts; the owner promotes them separately. The system does not automatically merge or spend on experiments. There is no live provider/GitHub validation yet; external hard caps and owner settings are prerequisites.
