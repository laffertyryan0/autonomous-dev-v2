# V2 roadmap — use V1 to build V2

Work in coherent, independently tested increments (usually small PRs). Small increments are a delivery mechanism, not an arbitrary cap on task complexity or research scale. Each stage must demonstrate its acceptance gate before live promotion. Never mark a stage complete until its substantive objective is achieved and verified; if blocked, explicitly document the blocker and retain the incomplete stage. Tests and prototypes may progress without live secrets. Do not implement everything in one run. Maintain `project/STATE.md` and preserve portable APIs.

| Stage | Deliverable | Gate |
|---|---|---|
| P0 | Supervised OpenCode bootstrap with PR summary and feedback | Local suite, then owner-confirmed new-repo smoke test |
| P1 | Pure deterministic risk classifier and operating modes | Table-driven fail-closed tests; no merge integration |
| P2 | Immutable proposal identity, trusted verification evidence, approval and audit state machine | Reject stale/replayed/ambiguous authorizations; fake adapters |
| P3 | Persistent budget reservations, reconciliation and external enforcement adapter | Atomic caps under concurrency, unknown usage halts, no real spend |
| P4 | Independent review and trusted checks; dry-run merge controller | Test against changed tests, workflow proposals, malicious PR metadata and races |
| P5 | Optional GitHub App adapter and low-risk auto-merge | Owner-reviewed permissions, branch rules, exact-head checks and sandbox repo dry run; explicit owner activation only |
| P6 | Budget-driven scheduling, recovery and bounded retries | Simulated day/month resets, failures, contention, pause/resume; no busy loop |
| P7 | Shared approval gateway core with durable database and fake transport | Multi-project isolation, single-use approval, audit and concurrency tests |
| P8 | Telegram adapter (buttons, questions, notifications) | Mock webhook validation; owner enrollment and sandbox live test before use |
| P9 | Optional SMS adapter and stronger high-risk confirmation | Verified inbound identity, replay protection; high-risk decisions require separate secure approval |
| P10 | Packaging, upgrade/migration, documentation and privacy/security review | Rehearse migration/rollback; V1 projects continue unaffected |

## Sequencing
- Start P1 now. P0 live validation may occur in parallel, but do not claim completion from the owner's previous V1 run.
- P1–P4 are offline or dry-run by default with respect to live integrations (no real GitHub, merge, provider or messaging calls). Local dependency installation, public dataset downloads and experiments remain authorized. A classifier or positive AI review alone never enables a merge.
- P5 requires independently verified controls and explicit owner activation. Until then all PRs require human merge.
- P7–P9 develop gateway code in `src/` with explicit interfaces and a real, tested local core; fake transports are only for unauthorized live services. It may later be extracted into `autonomous-dev-gateway` with a versioned protocol; no separate live service yet.
- At every stage keep security-sensitive changes inert until separately promoted. Paid research is a separate, later integration and remains disabled by default.

See `docs/V2_DESIGN.md` for design boundaries and `docs/V2_ACCEPTANCE.md` for tests and release gates.
