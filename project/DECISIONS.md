# Decisions and constraints

## Owner-established direction
- Preserve the working V1 framework and keep RASP-R1 running independently. Build V2 in a separate repository using V1 to develop it.
- Retain OpenCode, shell execution, OpenAI-compatible endpoints, scheduled work, PR summaries and PR comment feedback.
- Reduce routine approvals through configurable autonomy, while preserving owner approval for major costs, architecture and security changes.
- Support phone notifications and two-way remote approvals; a shared multi-project gateway is the target architecture. Telegram is the initial proposed adapter; SMS is optional later.
- Keep the original three GitHub settings for normal development (`OPENAI_API_KEY`, `OPENAI_BASE_URL`, `OPENAI_MODEL`). Do not reintroduce mandatory boolean confirmation variables. Extra credentials are optional and only for specifically enabled integrations.

## Bootstrap constraints (safe defaults, not new owner spending authorization)
- This repository runs supervised V1. Four-hour schedule, one open agent PR, human merge, paid experiment stub disabled. Disable workflows in GitHub UI when not using them.
- No autonomous merge, paid execution, gateway deployment or permission escalation authorized. Do not modify V1 or RASP-R1 remotely.
- Actual per-project and shared spending caps are selected and enforced by owner; no dollar figure here is authorization. Development uses a dedicated externally capped API key. Major costs require exact approved scope and maximum cost before execution.
- Gateway and policy code can be developed locally with fake adapters and credentials. Secrets are never committed or mounted into coding agents. Prefer fail-closed policy and a trusted deployment separate from the candidate checkout.
- Owner manually promotes control-plane proposals; approval of a PR containing inert proposals does not activate them. No broad PAT or branch-protection bypass.
- No live provider, GitHub App or messaging registration necessary for the initial tasks. Record all new owner decisions with provenance; never treat agent-generated project notes as real approval.
- 2026-12-08 owner PR feedback: local development is authorized to install open-source dependencies, access public package repositories, create virtual environments, download public datasets and run local experiments within existing resource budgets. Prefer working implementations over scaffolding, documentation and mocks; never mark a milestone complete until its substantive objective is verified; document blockers and retain incomplete milestones; avoid arbitrary limits on execution time, task complexity, dependency installation and research scale; resolve technical obstacles independently; preserve credential isolation, financial limits, security boundaries and major-expenditure approvals; distinguish genuine technical limitations from framework-imposed restrictions. Necessary enforcement changes go through the established inert control-plane proposal process.
