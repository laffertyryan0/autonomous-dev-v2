# Acceptance gates and test strategy

All gates apply before activating corresponding functionality. Local unit tests are not proof of hosted security, billing enforcement or live integration. Mark tests as actually executed, skipped, mocked or live-verified. The owner must approve privileged activation separately. Do not create live resources in CI.

| Gate | Required tests / evidence |
| --- | --- |
| Bootstrap | Full automation and project suite; parse workflow YAML and `bash -n` shell blocks; owner verifies OpenCode edits, tests, PR summary and one feedback round in the new repo |
| Risk classifier | Table-driven tests: valid small allowlisted change; supervised/paused modes; stale/missing verification; unknown mode/status/policy; sensitive paths and both rename endpoints; path traversal; test/dependency/control changes; deletion, binary, mode, submodule, oversize, untrusted author claims; all ambiguity holds or requires review |
| Approval | Wrong actor/repo/PR/SHA/policy/action/cost; expiry; replay/duplicate; concurrent approval; rejection; malformed request; stale proposal after edit; explicit scope and audit history |
| Ledger | Atomic simultaneous reservations never exceed caps; daily/monthly reset with in-flight reservations; duplicates; provider errors; unknown prices/usage; charge uncertainty; failed settlement; pause/resume; actual provider enforcement verified separately |
| Reviewer & merge | Mock trusted vs spoofed check evidence; candidate changes own tests; missing or failed checks; base/head race; PR closed or stale; required human review; inert proposal; network/timeout/ambiguous result; no bypass; dry-run proof, then owner-authorized sandbox repo integration |
| Scheduler | Fake clock and queue; budget exhausted; restart; duplicate delivery; cancelled run; one task ownership; paused mode; bounded retries/backoff; no new calls without reserve; no race with feedback or owner pause |
| Gateway | Multi-project role isolation; invalid webhook; wrong user/chat; forwarded commands; repeated callbacks; expired approval; stale head; no hidden paid fallback; durable state after restart; audit export; mock notifications without personal information |
| Remote approval | Owner enrolls account via trusted channel; test actual transport only with consent; high-risk additional confirmation; no bypass of required GitHub review; verify correct repo/action and actual result |
| Migration | Existing source/history/state untouched; configuration and schema migrations tested; start supervised; rollback disables privileged behavior; old projects still work without V2 |

## Testing approach
- Use Python standard-library `unittest` for the framework core where practical; open-source dependencies are allowed when they materially improve an implementation. Run `bash project/check.sh` and the existing automation tests. Keep tests deterministic and secret-free, with no model/API/messaging keys or paid calls. Add fixtures for malicious input and edge cases; use fake clocks, adapters and transaction concurrency tests.
- Use coherent PRs that introduce one bounded component with its tests; split large work rather than avoiding it. Do not claim an entire gate passed when only a subset exists, and never mark a milestone complete until its substantive objective is verified. If blocked, record the blocker and retain the incomplete milestone. Preserve tests and add negative cases as bugs are discovered.
- Once policy is implemented, protect its tests and trusted workflow version outside the candidate's control. A trusted reviewer must verify semantics, not only test exit status.
- A privileged integration proposal must identify exact files, changed permissions, threat model, cost behavior, rollback and validation commands. Owner manually promotes the proposal and performs the live sandbox check. No routine auto-merge until all preceding gates are satisfied.
