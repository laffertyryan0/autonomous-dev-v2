"""P1 acceptance tests for the offline risk classifier.

These tests are local and secret-free. They do not exercise GitHub, merge
integration, or any live control-plane behavior.
"""

import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from autonomous_dev_v2.policy import (  # noqa: E402
    Decision,
    OperatingMode,
    Policy,
    Candidate,
    Change,
    VerificationEvidence,
    classify,
    compute_change_digest,
)


BASE = "a" * 40
HEAD = "b" * 40


def make_policy(**overrides):
    values = {
        "allowed_path_prefixes": ("src/routine",),
        "allowed_paths": ("docs/notes.md",),
        "max_files": 5,
        "max_file_bytes": 4096,
        "max_total_bytes": 8192,
        "max_additions": 100,
        "max_deletions": 100,
    }
    values.update(overrides)
    return Policy(**values)


def make_candidate(changes, claims=()):
    return Candidate(
        base_sha=BASE,
        head_sha=HEAD,
        changes=tuple(changes),
        claims=tuple(claims),
    )


def make_evidence(changes, policy, **overrides):
    values = {
        "head_sha": HEAD,
        "base_sha": BASE,
        "policy_version": policy.version,
        "change_digest": compute_change_digest(tuple(changes)),
        "trusted": True,
        "verified": True,
    }
    values.update(overrides)
    return VerificationEvidence(**values)


def evaluate(changes, mode=OperatingMode.SEMI_AUTONOMOUS, policy=None, claims=()):
    policy = policy or make_policy()
    changes = tuple(changes)
    return classify(
        mode,
        policy,
        make_candidate(changes, claims),
        make_evidence(changes, policy),
    )


class RiskClassifierTests(unittest.TestCase):
    def test_small_allowlisted_change_in_each_mode(self):
        change = Change.modified(
            "src/routine/app.py", additions=3, deletions=1, size_bytes=120
        )
        for mode in (OperatingMode.SEMI_AUTONOMOUS, OperatingMode.AUTONOMOUS):
            with self.subTest(mode=mode):
                result = evaluate((change,), mode=mode)
                self.assertIs(result.decision, Decision.ELIGIBLE_FOR_AUTO_MERGE)
                self.assertEqual(result.reasons, ("routine_allowlisted",))
                self.assertTrue(result.eligible)

        result = evaluate((change,), mode=OperatingMode.SUPERVISED)
        self.assertIs(result.decision, Decision.APPROVAL_REQUIRED)
        self.assertEqual(result.reasons, ("supervised_mode",))

        result = evaluate((change,), mode=OperatingMode.PAUSED)
        self.assertIs(result.decision, Decision.HOLD)
        self.assertEqual(result.reasons, ("paused",))

        exact = Change.modified("docs/notes.md", additions=1, size_bytes=20)
        result = evaluate((exact,))
        self.assertIs(result.decision, Decision.ELIGIBLE_FOR_AUTO_MERGE)

    def test_unlisted_and_new_files_require_approval(self):
        unlisted = Change.modified("src/other/app.py", additions=1)
        result = evaluate((unlisted,))
        self.assertIs(result.decision, Decision.APPROVAL_REQUIRED)
        self.assertIn("path_not_allowlisted", result.reasons)

        new_file = Change.added("src/routine/new.py", additions=10)
        result = evaluate((new_file,))
        self.assertIs(result.decision, Decision.APPROVAL_REQUIRED)
        self.assertIn("new_file", result.reasons)

    def test_missing_stale_and_untrusted_evidence_hold(self):
        changes = (Change.modified("src/routine/app.py", additions=1),)
        candidate = make_candidate(changes)
        policy = make_policy()
        good = make_evidence(changes, policy)
        cases = {
            "missing": None,
            "untrusted": make_evidence(changes, policy, trusted=False),
            "failed": make_evidence(changes, policy, verified=False),
            "stale_head": make_evidence(changes, policy, head_sha="c" * 40),
            "stale_base": make_evidence(changes, policy, base_sha="d" * 40),
            "wrong_policy": make_evidence(
                changes, policy, policy_version="v2-p1-other"
            ),
            "stale_digest": make_evidence(
                changes, policy, change_digest="0" * 64
            ),
            "malformed_digest": make_evidence(
                changes, policy, change_digest="not-a-digest"
            ),
        }
        for label, evidence in cases.items():
            with self.subTest(label=label):
                result = classify(
                    OperatingMode.SEMI_AUTONOMOUS, policy, candidate, evidence
                )
                self.assertIs(result.decision, Decision.HOLD)
        self.assertIs(
            classify(
                OperatingMode.SEMI_AUTONOMOUS, policy, candidate, good
            ).decision,
            Decision.ELIGIBLE_FOR_AUTO_MERGE,
        )

    def test_unknown_mode_policy_status_and_malformed_inputs_hold(self):
        changes = (Change.modified("src/routine/app.py"),)
        candidate = make_candidate(changes)
        policy = make_policy()
        evidence = make_evidence(changes, policy)

        cases = [
            ("mode", "unrestricted", policy, candidate, evidence),
            (
                "policy_version",
                OperatingMode.SEMI_AUTONOMOUS,
                make_policy(version="v2-p1-future"),
                candidate,
                evidence,
            ),
            (
                "untrusted_policy",
                OperatingMode.SEMI_AUTONOMOUS,
                make_policy(trusted=False),
                candidate,
                evidence,
            ),
            (
                "status",
                OperatingMode.SEMI_AUTONOMOUS,
                policy,
                make_candidate((Change("copied", new_path="src/routine/a.py"),)),
                None,
            ),
            (
                "bad_candidate",
                OperatingMode.SEMI_AUTONOMOUS,
                policy,
                Candidate(base_sha="", head_sha=HEAD, changes=changes),
                None,
            ),
        ]
        for label, mode, pol, cand, ev in cases:
            with self.subTest(label=label):
                result = classify(mode, pol, cand, ev)
                self.assertIs(result.decision, Decision.HOLD)

        malformed = [
            Change.modified("src/routine/a.py", additions=-1),
            Change("modified", old_path="src/a.py", new_path="src/b.py"),
            Change("added", old_path="src/a.py", new_path="src/b.py"),
            Change.renamed("src/a.py", "src/a.py"),
            Change.modified("src/routine/a.py", new_mode="10064"),
        ]
        for change in malformed:
            with self.subTest(change=change):
                result = classify(
                    OperatingMode.SEMI_AUTONOMOUS,
                    policy,
                    make_candidate((change,)),
                    None,
                )
                self.assertIs(result.decision, Decision.HOLD)

    def test_invalid_paths_hold(self):
        bad_paths = [
            "../escape",
            "/etc/passwd",
            "src/../x",
            "src//x",
            "src/./x",
            "C:/x",
            "src\\x",
            ".git/config",
            "bad\x00path",
            " src/x",
            "src/x ",
            "src/CON.txt",
            "src/trailing.",
        ]
        for path in bad_paths:
            with self.subTest(path=path):
                policy = make_policy()
                candidate = make_candidate((Change.modified(path),))
                result = classify(
                    OperatingMode.SEMI_AUTONOMOUS, policy, candidate, None
                )
                self.assertIs(result.decision, Decision.HOLD)
                self.assertIn("invalid_path", result.reasons)
        with self.assertRaises(ValueError):
            compute_change_digest((Change.modified("../escape"),))

    def test_sensitive_paths_require_approval_even_when_allowlisted(self):
        paths = [
            ".github/workflows/ci.yml",
            "automation/agent.py",
            "AGENTS.md",
            ".gitignore",
            "docs/workflow-proposals/change.json",
            "src/autonomous_dev_v2/policy.py",
            "src/gateway/auth.py",
            "src/billing/budget.py",
            "src/merge_controller.py",
            "project/MISSION.md",
            "project/ROADMAP.md",
            "project/DECISIONS.md",
            "project/check.sh",
            "tests/test_policy.py",
            "src/routine/test_helper.py",
            "package.json",
            "requirements-dev.txt",
            "uv.lock",
            "Dockerfile",
            "Makefile",
            "tests.py",
            "config/prod.yaml",
            "deploy/prod.yml",
            "infra/main.tf",
            ".env",
            "secrets/prod.yaml",
            "SECURITY.md",
        ]
        for path in paths:
            with self.subTest(path=path):
                policy = make_policy(allowed_paths=(path,), allowed_path_prefixes=())
                result = evaluate((Change.modified(path),), policy=policy)
                self.assertIs(result.decision, Decision.APPROVAL_REQUIRED)
                self.assertTrue(
                    set(result.reasons)
                    & {
                        "control_plane_path",
                        "policy_code",
                        "security_document",
                        "test_change",
                        "dependency_change",
                        "deployment_path",
                        "credential_path",
                    },
                    result.reasons,
                )

    def test_rename_checks_both_endpoints_and_deletions(self):
        safe_rename = Change.renamed("src/routine/a.py", "src/routine/b.py")
        result = evaluate((safe_rename,))
        self.assertIs(result.decision, Decision.APPROVAL_REQUIRED)
        self.assertIn("rename", result.reasons)

        old_sensitive = Change.renamed(
            "src/autonomous_dev_v2/policy.py", "src/routine/b.py"
        )
        result = evaluate((old_sensitive,))
        self.assertIs(result.decision, Decision.APPROVAL_REQUIRED)
        self.assertIn("policy_code", result.reasons)

        new_sensitive = Change.renamed(
            "src/routine/a.py", ".github/workflows/ci.yml"
        )
        result = evaluate((new_sensitive,))
        self.assertIs(result.decision, Decision.APPROVAL_REQUIRED)
        self.assertIn("control_plane_path", result.reasons)

        removed = Change.removed("src/routine/a.py")
        result = evaluate((removed,))
        self.assertIs(result.decision, Decision.APPROVAL_REQUIRED)
        self.assertIn("deletion", result.reasons)

    def test_binary_mode_symlink_submodule_and_unknown_kind(self):
        cases = [
            (Change.modified("src/routine/a.py", binary=True), "binary"),
            (
                Change.modified(
                    "src/routine/a.py", old_mode="100644", new_mode="100755"
                ),
                "executable_mode",
            ),
            (Change.added("src/routine/link", kind="symlink"), "symlink"),
            (Change.modified("src/routine/sub", kind="submodule"), "submodule"),
            (Change.modified("src/routine/socket", kind="socket"), "unknown_file_kind"),
        ]
        for change, reason in cases:
            with self.subTest(reason=reason):
                result = evaluate((change,))
                self.assertIs(result.decision, Decision.APPROVAL_REQUIRED)
                self.assertIn(reason, result.reasons)

    def test_size_and_count_limits_require_approval(self):
        many = tuple(
            Change.modified("src/routine/f%d.py" % index, size_bytes=10)
            for index in range(6)
        )
        result = evaluate(many)
        self.assertIs(result.decision, Decision.APPROVAL_REQUIRED)
        self.assertIn("too_many_files", result.reasons)

        cases = [
            (
                Change.modified("src/routine/a.py", size_bytes=5000),
                "file_too_large",
            ),
            (
                Change.modified("src/routine/a.py", additions=101),
                "too_many_additions",
            ),
            (
                Change.modified("src/routine/a.py", deletions=101),
                "too_many_deletions",
            ),
        ]
        for change, reason in cases:
            with self.subTest(reason=reason):
                result = evaluate((change,))
                self.assertIs(result.decision, Decision.APPROVAL_REQUIRED)
                self.assertIn(reason, result.reasons)

        large = tuple(
            Change.modified("src/routine/f%d.py" % index, size_bytes=3000)
            for index in range(3)
        )
        result = evaluate(large)
        self.assertIs(result.decision, Decision.APPROVAL_REQUIRED)
        self.assertIn("diff_too_large", result.reasons)

    def test_untrusted_author_claims_are_ignored(self):
        safe = Change.modified("src/routine/app.py", additions=1)
        result = evaluate(
            (safe,),
            claims=(("risk", "low"), ("verified", "true"), ("routine", "yes")),
        )
        self.assertIs(result.decision, Decision.ELIGIBLE_FOR_AUTO_MERGE)

        sensitive = Change.modified("src/autonomous_dev_v2/policy.py")
        result = evaluate(
            (sensitive,), claims=(("risk", "low"), ("routine", "yes"))
        )
        self.assertIs(result.decision, Decision.APPROVAL_REQUIRED)
        self.assertIn("policy_code", result.reasons)

        policy = make_policy()
        candidate = make_candidate(
            (safe,), claims=(("verified", "true"), ("risk", "low"))
        )
        result = classify(
            OperatingMode.SEMI_AUTONOMOUS, policy, candidate, None
        )
        self.assertIs(result.decision, Decision.HOLD)
        self.assertEqual(result.reasons, ("missing_verification",))

    def test_unusual_paths_require_approval(self):
        for path in ("src/routine/.hidden.py", "src/routine/caf\u00e9.py"):
            with self.subTest(path=path):
                result = evaluate((Change.modified(path),))
                self.assertIs(result.decision, Decision.APPROVAL_REQUIRED)
                self.assertIn("unusual_path", result.reasons)

    def test_duplicate_paths_hold(self):
        changes = (
            Change.modified("src/routine/a.py"),
            Change.modified("src/routine/a.py"),
        )
        result = classify(
            OperatingMode.SEMI_AUTONOMOUS,
            make_policy(),
            make_candidate(changes),
            None,
        )
        self.assertIs(result.decision, Decision.HOLD)
        self.assertEqual(result.reasons, ("duplicate_path",))

    def test_digest_is_order_independent_and_binds_metadata(self):
        first = Change.modified("src/routine/a.py", additions=1)
        second = Change.modified("src/routine/b.py", additions=2)
        self.assertEqual(
            compute_change_digest((first, second)),
            compute_change_digest((second, first)),
        )
        changed = Change.modified("src/routine/b.py", additions=3)
        self.assertNotEqual(
            compute_change_digest((first, second)),
            compute_change_digest((first, changed)),
        )


if __name__ == "__main__":
    unittest.main()