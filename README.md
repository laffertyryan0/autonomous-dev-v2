# Autonomous Dev V2 — supervised development bootstrap

A separate project that uses the working V1 OpenCode development loop to build a more autonomous successor. **The advanced V2 functionality is a roadmap, not activated features.** V1 and existing RASP-R1 repositories are unaffected.

## What works in the bootstrap
- Scheduled OpenCode development with shell and configurable OpenAI-compatible API.
- Independent verification, agent PR creation and summaries.
- Owner-only PR Conversation commands (`@agent ...`, `@agent ask ...`, `@agent review`, `@agent test`).
- Human review/merge and inert control-plane proposals. Paid execution is deliberately disabled.

## Start developing V2
1. Extract into a new directory; create a **new private GitHub repository** `autonomous-dev-v2`, not an overwrite of V1. Include `.github/`. Create it with a `main` default branch. Keep workflows disabled until configuration and budget are ready.
2. Configure branch rules and Actions settings in `docs/AUTOMATION.md`. If your plan cannot enforce required protection, do not enable unattended writes.
3. Add a dedicated externally capped `OPENAI_API_KEY` secret and variables `OPENAI_BASE_URL`, `OPENAI_MODEL`. No mandatory boolean flags or Tinker credentials. Configure GitHub Actions spending limits separately. Adding keys to an enabled schedule permits API calls.
4. Run CI; manually dispatch Autonomous development from `main`. Inspect the first PR, approve CI if GitHub asks, review and merge. The agent's first task is an offline deterministic policy classifier.
5. Leave the four-hour schedule enabled only within your approved budget. To stop future model calls, disable both Autonomous development and Agent PR feedback; cancel running jobs separately.

Local checks (Python 3):

```bash
python -m unittest discover -s automation/tests -v
bash project/check.sh
```

## Handoff
- `AGENTS.md`: shared agent operating contract.
- `project/MISSION.md`, `ROADMAP.md`, `STATE.md`, `DECISIONS.md`: V2-specific goals, progress and decisions.
- `docs/AUTOMATION.md`, `docs/PR_FEEDBACK.md`: existing operation and maintenance.
- `docs/V2_DESIGN.md`, `docs/V2_ACCEPTANCE.md`: successor architecture, safety invariants and release gates.

Proposed V2 changes to automation arrive as inert JSON proposals. Review and promote them manually, after testing. No automatic merge, spending authorization, budget ledger, messaging service or remote approval gateway is active. The gateway is planned as a shared component with an extraction path into a separate repository. See the roadmap for order of implementation.
