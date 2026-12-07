# Owner decisions and constraints

- Architecture: existing OpenCode agent with shell, scheduled GitHub Actions, human-reviewed PRs.
- Default schedule: every four hours UTC, one outstanding agent PR, no autonomous merge.
- Generic automation must not depend on project domain. Privileged changes require separate promotion.
- No paid experiments authorized. Development API spending cap, model, provider and repository settings must be selected by owner before activation. Suggested cap $25/month is only a suggestion, not an authorization.
- Record subsequent owner-approved decisions here; do not invent approvals.
