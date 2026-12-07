# Roadmap — template upstream

- [ ] Owner deploys template, configures branch rules and externally enforced budget, verifies OpenCode shell and one complete PR cycle.
- [ ] Add robust smoke tests for the pinned OpenCode version and hosted-runner container.
- [ ] Improve diagnostics and read-only ingestion of owner PR/CI feedback; avoid injection from untrusted comments.
- [ ] Add independent budget gateway integration, provider usage reconciliation and owner-visible reporting.
- [ ] Improve support for multiple language toolchains, dependencies and project test commands.
- [ ] Improve control-plane proposal review/promotion ergonomics and verify provenance; never auto-promote.
- [ ] Add reusable workflow releases and documented upstream synchronization for forks.
- [ ] Add separately authorized experiment execution framework with scoped credentials and externally enforced limits; keep placeholder disabled until then.

Pick one bounded task each run. Owner deployment and smoke-test results are external blockers, not something to invent. Until deployment, improve local test coverage or documentation.
