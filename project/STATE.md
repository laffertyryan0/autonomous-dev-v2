# State — V2 successor development bootstrap

## Baseline
This package combines the prior generic OpenCode template, PR-summary patch and PR-feedback patch. The owner reported that OpenCode worked in their earlier project; this assembled repository has not yet been deployed or run live. It includes scheduled development, independent verification, bounded candidate export, inert control-plane proposals, PR summaries and owner-only `@agent` feedback. No automatic merging, real budget ledger, gateway, SMS/Telegram bot or paid experiment executor is installed. V1 remains unchanged.

## Next task — P1 risk classification (local, actionable)
Implement a pure Python, standard-library-only policy classifier under `src/autonomous_dev_v2/`, plus tests under `tests/`. Read `docs/V2_DESIGN.md` and `docs/V2_ACCEPTANCE.md` first. Start with immutable inputs: operating mode, trusted policy configuration, normalized changed paths/statuses and externally supplied verification evidence. Return a deterministic `hold`, `eligible_for_auto_merge` or `approval_required` result with reason codes. Missing/invalid evidence and unrecognized changes must fail closed. Do not call GitHub, merge, add credentials or change workflows. Test sensitive paths, renames/deletions, untrusted author assertions, stale head/base, changed tests/dependencies, oversized diffs and unknown modes. This is an offline candidate evaluator, not authority to merge.

After the first implementation, record results and limitations here; select the next unchecked small task in the roadmap. No owner deployment blocker prevents this offline task. Do not mark live integration complete until actual evidence exists. Owner must separately promote any privileged automation changes.
