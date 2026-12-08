"""P2 tests for immutable proposal identity.

Local, secret-free tests. They use a fake in-memory registry to exercise
malformed, ambiguous, mismatched and replayed identity rejection. They do not
call GitHub, persist state, merge, or treat identity as owner approval.
"""

import json
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from autonomous_dev_v2.policy import Change, compute_change_digest  # noqa: E402
from autonomous_dev_v2.proposal import (  # noqa: E402
    PROPOSAL_VERSION,
    ActionType,
    Proposal,
    ProposalIdentity,
    ProposalValidationError,
    build_identity,
    build_proposal,
    canonical_identity,
    canonical_proposal,
    compute_identity_digest,
    compute_proposal_id,
    validate_identity,
    validate_proposal,
    verify_identity_binding,
    verify_proposal_binding,
)


BASE = "a" * 40
HEAD = "b" * 40
OTHER_HEAD = "c" * 40
CHANGE_DIGEST = "d" * 64
MANIFEST_DIGEST = "e" * 64
CREATED = 1_700_000_000
EXPIRES = CREATED + 3600


def identity_fields(**overrides):
    values = {
        "repository_id": 123456789,
        "target_branch": "main",
        "base_sha": BASE,
        "pull_request_number": 42,
        "head_sha": HEAD,
        "change_digest": CHANGE_DIGEST,
        "policy_version": "v2-p1-1",
        "action_type": ActionType.MERGE,
    }
    values.update(overrides)
    return values


def make_identity(**overrides):
    return ProposalIdentity(**identity_fields(**overrides))


def make_experiment_identity(**overrides):
    values = identity_fields(
        action_type=ActionType.EXPERIMENT,
        experiment_manifest_digest=MANIFEST_DIGEST,
        provider="tinker",
        maximum_amount=250000,
        currency="USD",
    )
    values.update(overrides)
    return ProposalIdentity(**values)


def assert_reason(test, reason, callable_, *args, **kwargs):
    with test.assertRaises(ProposalValidationError) as caught:
        callable_(*args, **kwargs)
    test.assertEqual(caught.exception.reason, reason)


class FakeProposalRegistry:
    """In-memory fake adapter; no durability or authority is implied."""

    def __init__(self):
        self.by_proposal_id = {}
        self.by_identity_digest = {}

    def submit(self, proposal, now):
        validate_proposal(proposal, now=now)
        proposal_id = compute_proposal_id(proposal)
        identity_digest = compute_identity_digest(proposal.identity)
        if proposal_id in self.by_proposal_id:
            raise ProposalValidationError("replay")
        if identity_digest in self.by_identity_digest:
            raise ProposalValidationError("identity_reuse")
        self.by_proposal_id[proposal_id] = proposal
        self.by_identity_digest[identity_digest] = proposal_id
        return proposal_id

    def check(self, proposal_id, expected_identity, now):
        if proposal_id not in self.by_proposal_id:
            raise ProposalValidationError("unknown_proposal")
        return verify_proposal_binding(
            self.by_proposal_id[proposal_id], expected_identity, now=now
        )


class ProposalIdentityTests(unittest.TestCase):
    def test_valid_merge_identity_is_deterministic(self):
        identity = make_identity()
        normalized = validate_identity(identity)
        self.assertEqual(normalized["action_type"], "merge")
        self.assertIsNone(normalized["provider"])

        canonical = canonical_identity(identity)
        self.assertEqual(canonical, canonical_identity(make_identity()))
        parsed = json.loads(canonical)
        self.assertEqual(parsed["version"], PROPOSAL_VERSION)
        self.assertEqual(
            set(parsed), {"version", "identity"}
        )
        self.assertEqual(
            set(parsed["identity"]),
            {
                "repository_id",
                "target_branch",
                "base_sha",
                "pull_request_number",
                "head_sha",
                "change_digest",
                "policy_version",
                "action_type",
                "experiment_manifest_digest",
                "provider",
                "maximum_amount",
                "currency",
            },
        )
        digest = compute_identity_digest(identity)
        self.assertRegex(digest, r"^[0-9a-f]{64}$")
        self.assertEqual(digest, compute_identity_digest(make_identity()))

    def test_valid_experiment_identity(self):
        identity = make_experiment_identity()
        normalized = validate_identity(identity)
        self.assertEqual(normalized["action_type"], "experiment")
        self.assertEqual(normalized["provider"], "tinker")
        self.assertEqual(normalized["maximum_amount"], 250000)
        self.assertEqual(normalized["currency"], "USD")
        self.assertRegex(compute_identity_digest(identity), r"^[0-9a-f]{64}$")

    def test_identity_digest_binds_every_field(self):
        base = make_experiment_identity()
        baseline = compute_identity_digest(base)
        mutations = {
            "repository_id": 123456790,
            "target_branch": "release",
            "base_sha": "f" * 40,
            "pull_request_number": 43,
            "head_sha": OTHER_HEAD,
            "change_digest": "0" * 64,
            "policy_version": "v2-p1-2",
            "action_type": ActionType.MERGE,
            "experiment_manifest_digest": "1" * 64,
            "provider": "other",
            "maximum_amount": 250001,
            "currency": "EUR",
        }
        for field, value in mutations.items():
            with self.subTest(field=field):
                if field == "action_type":
                    # Switching to merge requires removing experiment scope.
                    changed = ProposalIdentity(
                        **identity_fields(
                            action_type=ActionType.MERGE,
                            experiment_manifest_digest=None,
                            provider=None,
                            maximum_amount=None,
                            currency=None,
                        )
                    )
                else:
                    values = identity_fields(
                        action_type=ActionType.EXPERIMENT,
                        experiment_manifest_digest=MANIFEST_DIGEST,
                        provider="tinker",
                        maximum_amount=250000,
                        currency="USD",
                    )
                    values[field] = value
                    changed = ProposalIdentity(**values)
                self.assertNotEqual(
                    baseline, compute_identity_digest(changed)
                )

    def test_invalid_repository_and_pull_request_numbers(self):
        for value in (0, -1, True, False, 1.5, "123", None, 2 ** 63):
            with self.subTest(field="repository_id", value=value):
                assert_reason(
                    self,
                    "invalid_repository_id",
                    validate_identity,
                    make_identity(repository_id=value),
                )
        for value in (0, -1, True, False, 1.5, "42", None, 2 ** 63):
            with self.subTest(field="pull_request_number", value=value):
                assert_reason(
                    self,
                    "invalid_pull_request_number",
                    validate_identity,
                    make_identity(pull_request_number=value),
                )

    def test_invalid_target_branches(self):
        bad_branches = [
            "",
            " main",
            "main ",
            "/main",
            "main/",
            "feature//x",
            "feature/../main",
            "../main",
            ".hidden/x",
            "feature/.hidden",
            "refs/heads/main",
            "main.",
            "feature.lock/x",
            "feature/x.lock",
            "has space",
            "has\ttab",
            "has~tilde",
            "has^caret",
            "has:colon",
            "has?question",
            "has*star",
            "has[bracket",
            "has\\backslash",
            "caf\u00e9",
            "line\nbreak",
            "main\n",
            "@",
            "a" * 256,
        ]
        for branch in bad_branches:
            with self.subTest(branch=branch):
                assert_reason(
                    self,
                    "invalid_target_branch",
                    validate_identity,
                    make_identity(target_branch=branch),
                )

    def test_invalid_revisions_and_digests(self):
        for value in ("", "a" * 39, "a" * 41, "A" * 40, "g" * 40, "a" * 64 + "\n", 123, None):
            with self.subTest(field="base_sha", value=value):
                assert_reason(
                    self,
                    "invalid_base_sha",
                    validate_identity,
                    make_identity(base_sha=value),
                )
            with self.subTest(field="head_sha", value=value):
                assert_reason(
                    self,
                    "invalid_head_sha",
                    validate_identity,
                    make_identity(head_sha=value),
                )
        for value in ("", "d" * 63, "D" * 64, "g" * 64, "d" * 64 + "\n", 123, None):
            with self.subTest(field="change_digest", value=value):
                assert_reason(
                    self,
                    "invalid_change_digest",
                    validate_identity,
                    make_identity(change_digest=value),
                )

    def test_invalid_policy_versions_and_action_types(self):
        for value in (
            "",
            "V2-P1-1",
            "has space",
            "-leading",
            ".leading",
            "a" * 65,
            "v2-p1-1\n",
            1,
            None,
        ):
            with self.subTest(policy_version=value):
                assert_reason(
                    self,
                    "invalid_policy_version",
                    validate_identity,
                    make_identity(policy_version=value),
                )
        for value in ("merge", "destroy", "", None, 1):
            with self.subTest(action_type=value):
                assert_reason(
                    self,
                    "unknown_action_type",
                    validate_identity,
                    make_identity(action_type=value),
                )
        # A raw string is not accepted even though ActionType is a str enum.
        assert_reason(
            self,
            "unknown_action_type",
            validate_identity,
            make_identity(action_type="merge"),
        )

    def test_experiment_scope_must_be_complete(self):
        for field in (
            "experiment_manifest_digest",
            "provider",
            "maximum_amount",
            "currency",
        ):
            values = identity_fields(
                action_type=ActionType.EXPERIMENT,
                experiment_manifest_digest=MANIFEST_DIGEST,
                provider="tinker",
                maximum_amount=1,
                currency="USD",
            )
            values[field] = None
            with self.subTest(missing=field):
                assert_reason(
                    self,
                    "incomplete_experiment_scope",
                    validate_identity,
                    ProposalIdentity(**values),
                )

    def test_merge_rejects_any_experiment_scope(self):
        extras = {
            "experiment_manifest_digest": MANIFEST_DIGEST,
            "provider": "tinker",
            "maximum_amount": 1,
            "currency": "USD",
        }
        for field, value in extras.items():
            with self.subTest(field=field):
                assert_reason(
                    self,
                    "unexpected_experiment_scope",
                    validate_identity,
                    make_identity(**{field: value}),
                )

    def test_invalid_experiment_scope_values(self):
        cases = [
            ("experiment_manifest_digest", "E" * 64, "invalid_experiment_manifest_digest"),
            ("experiment_manifest_digest", "e" * 63, "invalid_experiment_manifest_digest"),
            ("experiment_manifest_digest", "e" * 64 + "\n", "invalid_experiment_manifest_digest"),
            ("provider", "", "invalid_provider"),
            ("provider", "Tinker", "invalid_provider"),
            ("provider", "has/slash", "invalid_provider"),
            ("provider", "a" * 65, "invalid_provider"),
            ("provider", "tinker\n", "invalid_provider"),
            ("maximum_amount", 0, "invalid_maximum_amount"),
            ("maximum_amount", -1, "invalid_maximum_amount"),
            ("maximum_amount", True, "invalid_maximum_amount"),
            ("maximum_amount", 1.5, "invalid_maximum_amount"),
            ("maximum_amount", 2 ** 63, "invalid_maximum_amount"),
            ("currency", "usd", "invalid_currency"),
            ("currency", "US", "invalid_currency"),
            ("currency", "USDD", "invalid_currency"),
            ("currency", "U1D", "invalid_currency"),
            ("currency", "USD\n", "invalid_currency"),
            ("currency", 840, "invalid_currency"),
        ]
        for field, value, reason in cases:
            with self.subTest(field=field, value=value):
                assert_reason(
                    self,
                    reason,
                    validate_identity,
                    make_experiment_identity(**{field: value}),
                )

    def test_build_identity_uses_normalized_change_digest(self):
        first = Change.modified("src/routine/a.py", additions=1)
        second = Change.modified("src/routine/b.py", additions=2)
        fields = identity_fields()
        fields.pop("change_digest")
        identity = build_identity(changes=(first, second), **fields)
        expected = compute_change_digest((second, first))
        self.assertEqual(identity.change_digest, expected)
        self.assertEqual(
            identity.change_digest,
            compute_change_digest((first, second)),
        )

        assert_reason(
            self,
            "ambiguous_change_digest",
            build_identity,
            changes=(first,),
            change_digest=CHANGE_DIGEST,
            **fields,
        )
        assert_reason(
            self,
            "ambiguous_change_digest",
            build_identity,
            **fields,
        )
        assert_reason(
            self,
            "invalid_path",
            build_identity,
            changes=(Change.modified("../escape"),),
            **fields,
        )
        assert_reason(
            self,
            "empty_changes",
            build_identity,
            changes=(),
            **fields,
        )

    def test_build_identity_rejects_invalid_change_container(self):
        fields = identity_fields()
        fields.pop("change_digest")
        for changes in ([], [Change.modified("src/routine/a.py")], "not-changes"):
            with self.subTest(changes=type(changes).__name__):
                assert_reason(
                    self,
                    "invalid_changes",
                    build_identity,
                    changes=changes,
                    **fields,
                )

    def test_non_identity_inputs_fail_closed(self):
        for value in (None, "identity", object()):
            with self.subTest(value=type(value).__name__):
                assert_reason(self, "invalid_identity", validate_identity, value)


class ProposalTests(unittest.TestCase):
    def test_valid_proposal_is_deterministic(self):
        proposal = build_proposal(make_identity(), CREATED, EXPIRES)
        self.assertEqual(proposal.created_at, CREATED)
        self.assertEqual(proposal.expires_at, EXPIRES)
        validate_proposal(proposal)
        self.assertEqual(
            canonical_proposal(proposal),
            canonical_proposal(build_proposal(make_identity(), CREATED, EXPIRES)),
        )
        self.assertRegex(compute_proposal_id(proposal), r"^[0-9a-f]{64}$")
        self.assertEqual(proposal.proposal_id, compute_proposal_id(proposal))
        self.assertEqual(
            proposal.identity_digest, compute_identity_digest(proposal.identity)
        )
        parsed = json.loads(canonical_proposal(proposal))
        self.assertEqual(parsed["created_at"], CREATED)
        self.assertEqual(parsed["expires_at"], EXPIRES)

    def test_proposal_id_binds_validity_window(self):
        identity = make_identity()
        first = build_proposal(identity, CREATED, EXPIRES)
        renewed = build_proposal(identity, CREATED + 1, EXPIRES + 1)
        self.assertEqual(first.identity_digest, renewed.identity_digest)
        self.assertNotEqual(first.proposal_id, renewed.proposal_id)

    def test_invalid_creation_and_expiry_fields(self):
        identity = make_identity()
        for created, expires, reason in [
            (-1, EXPIRES, "invalid_created_at"),
            (True, EXPIRES, "invalid_created_at"),
            (1.5, EXPIRES, "invalid_created_at"),
            (2 ** 63, EXPIRES, "invalid_created_at"),
            (CREATED, -1, "invalid_expires_at"),
            (CREATED, False, "invalid_expires_at"),
            (CREATED, 1.5, "invalid_expires_at"),
            (CREATED, 2 ** 63, "invalid_expires_at"),
            (CREATED, CREATED, "invalid_expiry"),
            (CREATED, CREATED - 1, "invalid_expiry"),
        ]:
            with self.subTest(created=created, expires=expires):
                assert_reason(
                    self,
                    reason,
                    build_proposal,
                    identity,
                    created,
                    expires,
                )

    def test_validity_window_uses_exact_now(self):
        proposal = build_proposal(make_identity(), CREATED, EXPIRES)
        validate_proposal(proposal, now=CREATED)
        validate_proposal(proposal, now=EXPIRES - 1)
        assert_reason(
            self, "not_yet_valid", validate_proposal, proposal, CREATED - 1
        )
        assert_reason(self, "expired", validate_proposal, proposal, EXPIRES)
        assert_reason(
            self, "expired", validate_proposal, proposal, EXPIRES + 1
        )
        assert_reason(
            self, "invalid_now", validate_proposal, proposal, True
        )

    def test_non_proposal_inputs_fail_closed(self):
        for value in (None, "proposal", object()):
            with self.subTest(value=type(value).__name__):
                assert_reason(self, "invalid_proposal", validate_proposal, value)

    def test_verify_identity_binding_exact_match(self):
        identity = make_experiment_identity()
        self.assertTrue(
            verify_identity_binding(identity, make_experiment_identity())
        )
        self.assertTrue(
            verify_identity_binding(make_identity(), make_identity())
        )

    def test_verify_identity_binding_rejects_each_mismatch(self):
        identity = make_identity()
        mismatches = {
            "repository_id": 1,
            "target_branch": "release",
            "base_sha": "f" * 40,
            "pull_request_number": 43,
            "head_sha": OTHER_HEAD,
            "change_digest": "0" * 64,
            "policy_version": "v2-p1-2",
            "action_type": ActionType.EXPERIMENT,
        }
        for field, value in mismatches.items():
            with self.subTest(field=field):
                kwargs = identity_fields()
                kwargs[field] = value
                if field == "action_type":
                    kwargs.update(
                        experiment_manifest_digest=MANIFEST_DIGEST,
                        provider="tinker",
                        maximum_amount=1,
                        currency="USD",
                    )
                expected = ProposalIdentity(**kwargs)
                assert_reason(
                    self,
                    "identity_mismatch",
                    verify_identity_binding,
                    identity,
                    expected,
                )

        assert_reason(
            self,
            "invalid_expected_identity",
            verify_identity_binding,
            identity,
            "not-an-identity",
        )

    def test_verify_proposal_binding(self):
        identity = make_identity()
        proposal = build_proposal(identity, CREATED, EXPIRES)
        self.assertTrue(
            verify_proposal_binding(proposal, make_identity(), now=CREATED)
        )
        assert_reason(
            self,
            "identity_mismatch",
            verify_proposal_binding,
            proposal,
            make_identity(head_sha=OTHER_HEAD),
            now=CREATED,
        )
        assert_reason(
            self,
            "expired",
            verify_proposal_binding,
            proposal,
            make_identity(),
            now=EXPIRES,
        )


class FakeProposalRegistryTests(unittest.TestCase):
    def setUp(self):
        self.registry = FakeProposalRegistry()
        self.identity = make_identity()
        self.proposal = build_proposal(self.identity, CREATED, EXPIRES)

    def test_submit_and_check_exact_proposal(self):
        proposal_id = self.registry.submit(self.proposal, now=CREATED)
        self.assertTrue(
            self.registry.check(proposal_id, make_identity(), now=CREATED)
        )
        self.assertEqual(len(self.registry.by_proposal_id), 1)
        self.assertEqual(len(self.registry.by_identity_digest), 1)

    def test_exact_replay_is_rejected(self):
        self.registry.submit(self.proposal, now=CREATED)
        assert_reason(
            self,
            "replay",
            self.registry.submit,
            self.proposal,
            now=CREATED,
        )
        self.assertEqual(len(self.registry.by_proposal_id), 1)

    def test_identity_reuse_with_new_window_is_rejected(self):
        self.registry.submit(self.proposal, now=CREATED)
        renewed = build_proposal(
            make_identity(), CREATED + 1, EXPIRES + 1
        )
        self.assertNotEqual(
            self.proposal.proposal_id, renewed.proposal_id
        )
        assert_reason(
            self,
            "identity_reuse",
            self.registry.submit,
            renewed,
            now=CREATED + 1,
        )
        self.assertEqual(len(self.registry.by_proposal_id), 1)
        self.assertEqual(len(self.registry.by_identity_digest), 1)

    def test_stale_or_wrong_binding_is_rejected(self):
        proposal_id = self.registry.submit(self.proposal, now=CREATED)
        wrong = {
            "repository_id": 999,
            "target_branch": "release",
            "base_sha": "f" * 40,
            "pull_request_number": 43,
            "head_sha": OTHER_HEAD,
            "change_digest": "0" * 64,
            "policy_version": "v2-p1-other",
        }
        for field, value in wrong.items():
            with self.subTest(field=field):
                assert_reason(
                    self,
                    "identity_mismatch",
                    self.registry.check,
                    proposal_id,
                    make_identity(**{field: value}),
                    now=CREATED,
                )
        assert_reason(
            self,
            "unknown_proposal",
            self.registry.check,
            "0" * 64,
            self.identity,
            now=CREATED,
        )

    def test_expired_proposal_cannot_be_checked(self):
        proposal_id = self.registry.submit(self.proposal, now=CREATED)
        assert_reason(
            self,
            "expired",
            self.registry.check,
            proposal_id,
            self.identity,
            now=EXPIRES,
        )


if __name__ == "__main__":
    unittest.main()