"""P2 tests for the immutable approval and audit state machine.

Local, secret-free tests with fake adapters and fixed clocks. They exercise
exact proposal/identity binding, owner authorization, replay and duplicate
rejection, concurrent conflicting decisions, expiry, single-use consumption
and append-only audit integrity. They never call GitHub, persist state,
merge, or treat approval as merge authority.
"""

import dataclasses
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from autonomous_dev_v2.approval import (  # noqa: E402
    APPROVAL_VERSION,
    ApprovalAction,
    ApprovalStatus,
    ApprovalValidationError,
    AuditEvent,
    OwnerPrincipal,
    _compute_event_digest,
    _event_fields,
    approve,
    compute_approval_id,
    consume,
    expire,
    reject,
    request_approval,
    verify_approval_binding,
    verify_audit_trail,
)
from autonomous_dev_v2.proposal import (  # noqa: E402
    ActionType,
    ProposalIdentity,
    build_identity,
    build_proposal,
    compute_identity_digest,
    compute_proposal_id,
)


BASE = "a" * 40
HEAD = "b" * 40
OTHER_HEAD = "c" * 40
CHANGE_DIGEST = "d" * 64
MANIFEST_DIGEST = "e" * 64
CREATED = 1_700_000_000
EXPIRES = CREATED + 3600
REPOSITORY_ID = 123456789
OTHER_REPOSITORY_ID = 987654321
OWNER_ID = 4242
OTHER_OWNER_ID = 4243


def identity_fields(**overrides):
    values = {
        "repository_id": REPOSITORY_ID,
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


def make_owner(**overrides):
    values = {
        "owner_id": OWNER_ID,
        "repository_id": REPOSITORY_ID,
        "verified": True,
    }
    values.update(overrides)
    return OwnerPrincipal(**values)


def make_proposal(identity=None, created=CREATED, expires=EXPIRES):
    return build_proposal(
        identity if identity is not None else make_identity(),
        created,
        expires,
    )


def make_record(**overrides):
    proposal = overrides.pop("proposal", None) or make_proposal()
    owner = overrides.pop("owner", None) or make_owner()
    now = overrides.pop("now", CREATED)
    if overrides:
        raise AssertionError("unexpected helper arguments: %r" % overrides)
    return request_approval(proposal, owner, now)


def assert_reason(test, reason, callable_, *args, **kwargs):
    with test.assertRaises(ApprovalValidationError) as caught:
        callable_(*args, **kwargs)
    test.assertEqual(caught.exception.reason, reason)


class FakeApprovalStore:
    """In-memory fake adapter with compare-and-swap; no durability."""

    def __init__(self):
        self.by_approval_id = {}
        self.by_identity_digest = {}

    def submit(self, proposal, owner, now):
        record = request_approval(proposal, owner, now)
        if record.approval_id in self.by_approval_id:
            raise ApprovalValidationError("replay")
        identity_digest = compute_identity_digest(proposal.identity)
        if identity_digest in self.by_identity_digest:
            raise ApprovalValidationError("identity_reuse")
        self.by_approval_id[record.approval_id] = record
        self.by_identity_digest[identity_digest] = record.approval_id
        return record

    def get(self, approval_id):
        if approval_id not in self.by_approval_id:
            raise ApprovalValidationError("unknown_approval")
        return self.by_approval_id[approval_id]

    def compare_and_set(self, approval_id, expected_revision, new_record):
        current = self.get(approval_id)
        if current.revision != expected_revision:
            raise ApprovalValidationError("concurrent_modification")
        if new_record.approval_id != approval_id:
            raise ApprovalValidationError("approval_mismatch")
        if new_record.revision != expected_revision + 1:
            raise ApprovalValidationError("invalid_revision")
        verify_audit_trail(new_record)
        self.by_approval_id[approval_id] = new_record
        return new_record


class ApprovalRequestTests(unittest.TestCase):
    def test_request_creates_pending_bound_record(self):
        identity = make_identity()
        proposal = make_proposal(identity)
        owner = make_owner()
        record = request_approval(proposal, owner, CREATED)

        self.assertEqual(record.status, ApprovalStatus.PENDING)
        self.assertEqual(record.revision, 0)
        self.assertEqual(record.owner, owner)
        self.assertEqual(record.proposal, proposal)
        self.assertEqual(
            record.approval_id, compute_approval_id(proposal, owner)
        )
        self.assertRegex(record.approval_id, r"^[0-9a-f]{64}$")
        self.assertEqual(len(record.events), 1)

        event = record.events[0]
        self.assertEqual(event.sequence, 0)
        self.assertEqual(event.action, "request")
        self.assertIsNone(event.from_status)
        self.assertEqual(event.to_status, "pending")
        self.assertEqual(event.actor_id, OWNER_ID)
        self.assertEqual(event.occurred_at, CREATED)
        self.assertEqual(event.previous_digest, "0" * 64)
        self.assertEqual(
            event.proposal_id, compute_proposal_id(proposal)
        )
        self.assertEqual(
            event.identity_digest, compute_identity_digest(identity)
        )
        self.assertEqual(event.approval_id, record.approval_id)
        self.assertTrue(verify_audit_trail(record))
        self.assertTrue(
            verify_approval_binding(record, identity, now=CREATED)
        )

    def test_request_is_deterministic(self):
        first = make_record()
        second = make_record()
        self.assertEqual(first, second)
        self.assertEqual(first.approval_id, second.approval_id)

    def test_approval_id_binds_owner_and_validity_window(self):
        proposal = make_proposal()
        baseline = compute_approval_id(proposal, make_owner())
        self.assertEqual(
            baseline, compute_approval_id(proposal, make_owner())
        )
        self.assertNotEqual(
            baseline,
            compute_approval_id(
                proposal, make_owner(owner_id=OTHER_OWNER_ID)
            ),
        )
        self.assertNotEqual(
            baseline,
            compute_approval_id(
                proposal,
                make_owner(repository_id=OTHER_REPOSITORY_ID),
            ),
        )
        renewed = make_proposal(created=CREATED + 1, expires=EXPIRES + 1)
        self.assertNotEqual(
            baseline, compute_approval_id(renewed, make_owner())
        )
        other_head = make_proposal(make_identity(head_sha=OTHER_HEAD))
        self.assertNotEqual(
            baseline, compute_approval_id(other_head, make_owner())
        )

    def test_invalid_principals_fail_closed(self):
        proposal = make_proposal()
        for value in (None, "owner", object()):
            with self.subTest(value=type(value).__name__):
                assert_reason(
                    self,
                    "invalid_principal",
                    request_approval,
                    proposal,
                    value,
                    CREATED,
                )
        for field, value in (
            ("owner_id", 0),
            ("owner_id", -1),
            ("owner_id", True),
            ("owner_id", 1.5),
            ("owner_id", "4242"),
            ("repository_id", 0),
            ("repository_id", True),
            ("verified", 1),
            ("verified", None),
        ):
            with self.subTest(field=field, value=value):
                assert_reason(
                    self,
                    "invalid_principal",
                    request_approval,
                    proposal,
                    make_owner(**{field: value}),
                    CREATED,
                )
        assert_reason(
            self,
            "unverified_principal",
            request_approval,
            proposal,
            make_owner(verified=False),
            CREATED,
        )

    def test_principal_must_be_bound_to_proposal_repository(self):
        assert_reason(
            self,
            "principal_repository_mismatch",
            request_approval,
            make_proposal(),
            make_owner(repository_id=OTHER_REPOSITORY_ID),
            CREATED,
        )

    def test_invalid_times_and_proposals_fail_closed(self):
        proposal = make_proposal()
        for now, reason in (
            (CREATED - 1, "not_yet_valid"),
            (EXPIRES, "expired"),
            (EXPIRES + 1, "expired"),
            (True, "invalid_now"),
            (-1, "invalid_now"),
            (1.5, "invalid_now"),
            ("now", "invalid_now"),
        ):
            with self.subTest(now=now):
                assert_reason(
                    self,
                    reason,
                    request_approval,
                    proposal,
                    make_owner(),
                    now,
                )
        for value in (None, "proposal", object()):
            with self.subTest(proposal=type(value).__name__):
                assert_reason(
                    self,
                    "invalid_proposal",
                    request_approval,
                    value,
                    make_owner(),
                    CREATED,
                )


class ApprovalTransitionTests(unittest.TestCase):
    def setUp(self):
        self.identity = make_identity()
        self.proposal = make_proposal(self.identity)
        self.owner = make_owner()
        self.record = request_approval(
            self.proposal, self.owner, CREATED
        )

    def do_approve(self, record=None, now=CREATED + 1, revision=0):
        return approve(
            record or self.record,
            self.proposal,
            self.owner,
            self.identity,
            now,
            revision,
        )

    def do_reject(self, record=None, now=CREATED + 1, revision=0):
        return reject(
            record or self.record,
            self.proposal,
            self.owner,
            self.identity,
            now,
            revision,
        )

    def test_approve_pending_record(self):
        approved = self.do_approve()
        self.assertEqual(approved.status, ApprovalStatus.APPROVED)
        self.assertEqual(approved.revision, 1)
        self.assertEqual(len(approved.events), 2)
        event = approved.events[-1]
        self.assertEqual(event.action, "approve")
        self.assertEqual(event.from_status, "pending")
        self.assertEqual(event.to_status, "approved")
        self.assertEqual(event.actor_id, OWNER_ID)
        self.assertEqual(event.sequence, 1)
        self.assertEqual(
            event.previous_digest,
            self.record.events[-1].event_digest,
        )
        self.assertTrue(verify_audit_trail(approved))
        # Original immutable record is unchanged.
        self.assertEqual(self.record.status, ApprovalStatus.PENDING)
        self.assertEqual(self.record.revision, 0)
        self.assertEqual(len(self.record.events), 1)

    def test_reject_pending_record(self):
        rejected = self.do_reject()
        self.assertEqual(rejected.status, ApprovalStatus.REJECTED)
        self.assertEqual(rejected.revision, 1)
        self.assertEqual(rejected.events[-1].action, "reject")
        self.assertEqual(rejected.events[-1].from_status, "pending")
        self.assertEqual(rejected.events[-1].to_status, "rejected")
        self.assertTrue(verify_audit_trail(rejected))

    def test_consume_approved_record_exactly_once(self):
        approved = self.do_approve()
        consumed = consume(
            approved,
            self.proposal,
            self.owner,
            self.identity,
            CREATED + 2,
            1,
        )
        self.assertEqual(consumed.status, ApprovalStatus.CONSUMED)
        self.assertEqual(consumed.revision, 2)
        self.assertEqual(
            [event.action for event in consumed.events],
            ["request", "approve", "consume"],
        )
        self.assertTrue(verify_audit_trail(consumed))
        assert_reason(
            self,
            "already_consumed",
            consume,
            consumed,
            self.proposal,
            self.owner,
            self.identity,
            CREATED + 3,
            2,
        )

    def test_duplicate_and_invalid_transitions_are_rejected(self):
        approved = self.do_approve()
        for callable_, args in (
            (approve, (approved,)),
            (reject, (approved,)),
        ):
            assert_reason(
                self,
                "already_approved",
                callable_,
                *args,
                self.proposal,
                self.owner,
                self.identity,
                CREATED + 2,
                1,
            )

        rejected = self.do_reject()
        assert_reason(
            self,
            "already_rejected",
            approve,
            rejected,
            self.proposal,
            self.owner,
            self.identity,
            CREATED + 2,
            1,
        )
        assert_reason(
            self,
            "already_rejected",
            reject,
            rejected,
            self.proposal,
            self.owner,
            self.identity,
            CREATED + 2,
            1,
        )
        # Consumption requires prior approval.
        assert_reason(
            self,
            "invalid_transition",
            consume,
            self.record,
            self.proposal,
            self.owner,
            self.identity,
            CREATED + 2,
            0,
        )
        # Rejection is terminal for the initial policy.
        assert_reason(
            self,
            "invalid_transition",
            expire,
            rejected,
            self.proposal,
            self.identity,
            EXPIRES,
            1,
        )

    def test_expire_pending_and_approved_records(self):
        expired = expire(
            self.record,
            self.proposal,
            self.identity,
            EXPIRES,
            0,
        )
        self.assertEqual(expired.status, ApprovalStatus.EXPIRED)
        self.assertEqual(expired.revision, 1)
        event = expired.events[-1]
        self.assertEqual(event.action, "expire")
        self.assertIsNone(event.actor_id)
        self.assertEqual(event.from_status, "pending")
        self.assertEqual(event.to_status, "expired")
        self.assertTrue(verify_audit_trail(expired))

        approved = self.do_approve()
        expired_approved = expire(
            approved,
            self.proposal,
            self.identity,
            EXPIRES + 1,
            1,
        )
        self.assertEqual(
            expired_approved.status, ApprovalStatus.EXPIRED
        )
        self.assertEqual(expired_approved.revision, 2)
        self.assertEqual(
            [event.action for event in expired_approved.events],
            ["request", "approve", "expire"],
        )
        self.assertTrue(verify_audit_trail(expired_approved))

    def test_expire_requires_actual_expiry_and_nonterminal_state(self):
        assert_reason(
            self,
            "not_expired",
            expire,
            self.record,
            self.proposal,
            self.identity,
            EXPIRES - 1,
            0,
        )
        expired = expire(
            self.record,
            self.proposal,
            self.identity,
            EXPIRES,
            0,
        )
        assert_reason(
            self,
            "already_expired",
            expire,
            expired,
            self.proposal,
            self.identity,
            EXPIRES + 1,
            1,
        )
        consumed = consume(
            self.do_approve(),
            self.proposal,
            self.owner,
            self.identity,
            CREATED + 2,
            1,
        )
        assert_reason(
            self,
            "invalid_transition",
            expire,
            consumed,
            self.proposal,
            self.identity,
            EXPIRES,
            2,
        )

    def test_expected_revision_is_required_and_exact(self):
        assert_reason(
            self,
            "stale_revision",
            approve,
            self.record,
            self.proposal,
            self.owner,
            self.identity,
            CREATED + 1,
            1,
        )
        for revision in (True, False, -1, 1.5, "0", None, 2 ** 63):
            with self.subTest(revision=revision):
                assert_reason(
                    self,
                    "invalid_revision",
                    approve,
                    self.record,
                    self.proposal,
                    self.owner,
                    self.identity,
                    CREATED + 1,
                    revision,
                )
        approved = self.do_approve()
        # Revision is checked before the current status.
        assert_reason(
            self,
            "stale_revision",
            approve,
            approved,
            self.proposal,
            self.owner,
            self.identity,
            CREATED + 2,
            0,
        )

    def test_expired_and_not_yet_valid_proposals_block_transitions(self):
        for callable_, args in (
            (approve, (self.record,)),
            (reject, (self.record,)),
        ):
            assert_reason(
                self,
                "expired",
                callable_,
                *args,
                self.proposal,
                self.owner,
                self.identity,
                EXPIRES,
                0,
            )
            assert_reason(
                self,
                "not_yet_valid",
                callable_,
                *args,
                self.proposal,
                self.owner,
                self.identity,
                CREATED - 1,
                0,
            )
        approved = self.do_approve()
        assert_reason(
            self,
            "expired",
            consume,
            approved,
            self.proposal,
            self.owner,
            self.identity,
            EXPIRES,
            1,
        )


class ApprovalBindingTests(unittest.TestCase):
    def setUp(self):
        self.identity = make_identity()
        self.proposal = make_proposal(self.identity)
        self.owner = make_owner()
        self.record = request_approval(
            self.proposal, self.owner, CREATED
        )

    def test_wrong_actor_is_rejected(self):
        other = make_owner(owner_id=OTHER_OWNER_ID)
        assert_reason(
            self,
            "wrong_actor",
            approve,
            self.record,
            self.proposal,
            other,
            self.identity,
            CREATED + 1,
            0,
        )
        assert_reason(
            self,
            "wrong_actor",
            reject,
            self.record,
            self.proposal,
            other,
            self.identity,
            CREATED + 1,
            0,
        )

    def test_unverified_and_malformed_actors_are_rejected(self):
        assert_reason(
            self,
            "unverified_principal",
            approve,
            self.record,
            self.proposal,
            make_owner(verified=False),
            self.identity,
            CREATED + 1,
            0,
        )
        for field, value in (
            ("owner_id", 0),
            ("owner_id", True),
            ("repository_id", 0),
            ("verified", 1),
        ):
            with self.subTest(field=field, value=value):
                assert_reason(
                    self,
                    "invalid_principal",
                    approve,
                    self.record,
                    self.proposal,
                    make_owner(**{field: value}),
                    self.identity,
                    CREATED + 1,
                    0,
                )

    def test_actor_from_wrong_repository_is_rejected(self):
        assert_reason(
            self,
            "actor_repository_mismatch",
            approve,
            self.record,
            self.proposal,
            make_owner(repository_id=OTHER_REPOSITORY_ID),
            self.identity,
            CREATED + 1,
            0,
        )

    def test_expected_identity_mismatch_for_each_bound_field(self):
        mutations = {
            "repository_id": OTHER_REPOSITORY_ID,
            "target_branch": "release",
            "base_sha": "f" * 40,
            "pull_request_number": 43,
            "head_sha": OTHER_HEAD,
            "change_digest": "0" * 64,
            "policy_version": "v2-p1-2",
        }
        for field, value in mutations.items():
            with self.subTest(field=field):
                expected = make_identity(**{field: value})
                assert_reason(
                    self,
                    "identity_mismatch",
                    approve,
                    self.record,
                    self.proposal,
                    self.owner,
                    expected,
                    CREATED + 1,
                    0,
                )
                self.assertTrue(verify_audit_trail(self.record))

    def test_experiment_action_scope_and_cost_must_match(self):
        experiment = make_experiment_identity()
        proposal = make_proposal(experiment)
        record = request_approval(proposal, self.owner, CREATED)
        mutations = {
            "experiment_manifest_digest": "1" * 64,
            "provider": "other",
            "maximum_amount": 1,
            "currency": "EUR",
            "action_type": ActionType.MERGE,
        }
        for field, value in mutations.items():
            with self.subTest(field=field):
                if field == "action_type":
                    expected = make_identity()
                else:
                    expected = make_experiment_identity(
                        **{field: value}
                    )
                assert_reason(
                    self,
                    "identity_mismatch",
                    approve,
                    record,
                    proposal,
                    self.owner,
                    expected,
                    CREATED + 1,
                    0,
                )
        # A raw string is not a valid action type.
        assert_reason(
            self,
            "unknown_action_type",
            approve,
            record,
            proposal,
            self.owner,
            make_experiment_identity(action_type="merge"),
            CREATED + 1,
            0,
        )

    def test_wrong_or_malformed_proposal_object_is_rejected(self):
        renewed = make_proposal(
            self.identity, CREATED + 1, EXPIRES + 1
        )
        assert_reason(
            self,
            "proposal_mismatch",
            approve,
            self.record,
            renewed,
            self.owner,
            self.identity,
            CREATED + 1,
            0,
        )
        other_proposal = make_proposal(make_identity(head_sha=OTHER_HEAD))
        assert_reason(
            self,
            "proposal_mismatch",
            approve,
            self.record,
            other_proposal,
            self.owner,
            self.identity,
            CREATED + 1,
            0,
        )
        for value in (None, "proposal", object()):
            with self.subTest(proposal=type(value).__name__):
                assert_reason(
                    self,
                    "invalid_proposal",
                    approve,
                    self.record,
                    value,
                    self.owner,
                    self.identity,
                    CREATED + 1,
                    0,
                )

    def test_stale_proposal_after_edit_is_rejected(self):
        edited_identity = make_identity(head_sha=OTHER_HEAD)
        assert_reason(
            self,
            "identity_mismatch",
            approve,
            self.record,
            self.proposal,
            self.owner,
            edited_identity,
            CREATED + 1,
            0,
        )
        assert_reason(
            self,
            "identity_mismatch",
            verify_approval_binding,
            self.record,
            edited_identity,
            now=CREATED + 1,
        )

    def test_malformed_expected_identity_fails_closed(self):
        for value in (None, "identity", object(), 1):
            with self.subTest(value=type(value).__name__):
                assert_reason(
                    self,
                    "invalid_expected_identity",
                    approve,
                    self.record,
                    self.proposal,
                    self.owner,
                    value,
                    CREATED + 1,
                    0,
                )

    def test_verify_approval_binding_checks_validity_and_scope(self):
        self.assertTrue(
            verify_approval_binding(
                self.record, make_identity(), now=CREATED
            )
        )
        assert_reason(
            self,
            "expired",
            verify_approval_binding,
            self.record,
            self.identity,
            now=EXPIRES,
        )


class AuditTrailTests(unittest.TestCase):
    def setUp(self):
        self.identity = make_identity()
        self.proposal = make_proposal(self.identity)
        self.owner = make_owner()
        self.record = request_approval(
            self.proposal, self.owner, CREATED
        )
        self.approved = approve(
            self.record,
            self.proposal,
            self.owner,
            self.identity,
            CREATED + 1,
            0,
        )
        self.consumed = consume(
            self.approved,
            self.proposal,
            self.owner,
            self.identity,
            CREATED + 2,
            1,
        )

    def test_audit_history_records_scope_and_order(self):
        self.assertTrue(verify_audit_trail(self.consumed))
        self.assertEqual(
            [event.action for event in self.consumed.events],
            ["request", "approve", "consume"],
        )
        self.assertEqual(
            [event.to_status for event in self.consumed.events],
            ["pending", "approved", "consumed"],
        )
        self.assertEqual(
            [event.sequence for event in self.consumed.events],
            [0, 1, 2],
        )
        self.assertEqual(
            [event.occurred_at for event in self.consumed.events],
            [CREATED, CREATED + 1, CREATED + 2],
        )
        for event in self.consumed.events:
            self.assertEqual(
                event.approval_id, self.consumed.approval_id
            )
            self.assertEqual(
                event.proposal_id,
                compute_proposal_id(self.proposal),
            )
            self.assertEqual(
                event.identity_digest,
                compute_identity_digest(self.identity),
            )
            self.assertRegex(event.event_digest, r"^[0-9a-f]{64}$")

    def test_modified_event_fields_are_detected(self):
        mutations = {
            "sequence": 1,
            "action": "reject",
            "from_status": "approved",
            "to_status": "consumed",
            "actor_id": OTHER_OWNER_ID,
            "occurred_at": CREATED + 1,
            "approval_id": "0" * 64,
            "proposal_id": "0" * 64,
            "identity_digest": "0" * 64,
            "previous_digest": "1" * 64,
            "event_digest": "2" * 64,
        }
        for field, value in mutations.items():
            with self.subTest(field=field):
                event = dataclasses.replace(
                    self.record.events[0], **{field: value}
                )
                tampered = dataclasses.replace(
                    self.record, events=(event,)
                )
                assert_reason(
                    self,
                    "audit_mismatch",
                    verify_audit_trail,
                    tampered,
                )

    def test_unhashable_and_mistyped_event_fields_fail_closed(self):
        for field in ("action", "from_status", "to_status"):
            with self.subTest(field=field):
                event = dataclasses.replace(
                    self.record.events[0],
                    **{field: ["pending"]},
                )
                tampered = dataclasses.replace(
                    self.record, events=(event,)
                )
                assert_reason(
                    self,
                    "audit_mismatch",
                    verify_audit_trail,
                    tampered,
                )
        owner_one = make_owner(owner_id=1)
        record_one = request_approval(
            self.proposal, owner_one, CREATED
        )
        event = dataclasses.replace(
            record_one.events[0], actor_id=True
        )
        tampered = dataclasses.replace(
            record_one, events=(event,)
        )
        assert_reason(
            self,
            "audit_mismatch",
            verify_audit_trail,
            tampered,
        )

    def test_status_revision_and_owner_tampering_are_detected(self):
        for tampered in (
            dataclasses.replace(
                self.record, status=ApprovalStatus.APPROVED
            ),
            dataclasses.replace(self.record, revision=1),
            dataclasses.replace(
                self.record, approval_id="0" * 64
            ),
            dataclasses.replace(
                self.record,
                owner=make_owner(owner_id=OTHER_OWNER_ID),
            ),
        ):
            assert_reason(
                self,
                "audit_mismatch",
                verify_audit_trail,
                tampered,
            )

    def test_forged_transition_with_recomputed_hashes_is_rejected(self):
        # An attacker can recompute a hash chain but cannot make an illegal
        # pending -> consumed transition pass structural verification.
        fields = _event_fields(
            sequence=1,
            action=ApprovalAction.CONSUME.value,
            from_status=ApprovalStatus.PENDING.value,
            to_status=ApprovalStatus.CONSUMED.value,
            actor_id=OWNER_ID,
            occurred_at=CREATED + 1,
            approval_id=self.record.approval_id,
            proposal_id=compute_proposal_id(self.proposal),
            identity_digest=compute_identity_digest(self.identity),
            previous_digest=self.record.events[-1].event_digest,
        )
        forged_event = AuditEvent(
            **fields,
            event_digest=_compute_event_digest(fields),
        )
        forged = dataclasses.replace(
            self.record,
            status=ApprovalStatus.CONSUMED,
            revision=1,
            events=self.record.events + (forged_event,),
        )
        assert_reason(
            self,
            "audit_mismatch",
            verify_audit_trail,
            forged,
        )

    def test_malformed_records_fail_closed(self):
        for value in (None, "record", object()):
            with self.subTest(value=type(value).__name__):
                assert_reason(
                    self,
                    "invalid_record",
                    verify_audit_trail,
                    value,
                )
        for events in ((), [], "events"):
            with self.subTest(events=type(events).__name__):
                assert_reason(
                    self,
                    "invalid_audit",
                    verify_audit_trail,
                    dataclasses.replace(self.record, events=events),
                )
        assert_reason(
            self,
            "invalid_status",
            verify_audit_trail,
            dataclasses.replace(self.record, status="pending"),
        )
        for revision in (True, -1, 1.5, "0"):
            with self.subTest(revision=revision):
                assert_reason(
                    self,
                    "invalid_revision",
                    verify_audit_trail,
                    dataclasses.replace(
                        self.record, revision=revision
                    ),
                )

    def test_audit_version_is_explicit(self):
        self.assertEqual(APPROVAL_VERSION, "v2-p2-approval-1")


class FakeApprovalStoreTests(unittest.TestCase):
    def setUp(self):
        self.store = FakeApprovalStore()
        self.identity = make_identity()
        self.proposal = make_proposal(self.identity)
        self.owner = make_owner()

    def test_submit_and_get_exact_record(self):
        record = self.store.submit(
            self.proposal, self.owner, CREATED
        )
        self.assertEqual(
            self.store.get(record.approval_id), record
        )
        self.assertEqual(len(self.store.by_approval_id), 1)
        self.assertEqual(len(self.store.by_identity_digest), 1)
        assert_reason(
            self,
            "unknown_approval",
            self.store.get,
            "0" * 64,
        )

    def test_exact_replay_and_identity_reuse_are_rejected(self):
        self.store.submit(self.proposal, self.owner, CREATED)
        assert_reason(
            self,
            "replay",
            self.store.submit,
            self.proposal,
            self.owner,
            CREATED,
        )
        renewed = make_proposal(
            self.identity, CREATED + 1, EXPIRES + 1
        )
        assert_reason(
            self,
            "identity_reuse",
            self.store.submit,
            renewed,
            self.owner,
            CREATED + 1,
        )
        self.assertEqual(len(self.store.by_approval_id), 1)
        self.assertEqual(len(self.store.by_identity_digest), 1)

    def test_compare_and_set_requires_current_revision(self):
        record = self.store.submit(
            self.proposal, self.owner, CREATED
        )
        approved = approve(
            record,
            self.proposal,
            self.owner,
            self.identity,
            CREATED + 1,
            0,
        )
        stored = self.store.compare_and_set(
            record.approval_id, 0, approved
        )
        self.assertEqual(stored.status, ApprovalStatus.APPROVED)
        self.assertEqual(
            self.store.get(record.approval_id).status,
            ApprovalStatus.APPROVED,
        )

        stale = approve(
            record,
            self.proposal,
            self.owner,
            self.identity,
            CREATED + 2,
            0,
        )
        assert_reason(
            self,
            "concurrent_modification",
            self.store.compare_and_set,
            record.approval_id,
            0,
            stale,
        )
        # The accepted decision remains authoritative.
        self.assertEqual(
            self.store.get(record.approval_id),
            approved,
        )

    def test_concurrent_conflicting_decisions_have_one_winner(self):
        record = self.store.submit(
            self.proposal, self.owner, CREATED
        )
        approved = approve(
            record,
            self.proposal,
            self.owner,
            self.identity,
            CREATED + 1,
            0,
        )
        rejected = reject(
            record,
            self.proposal,
            self.owner,
            self.identity,
            CREATED + 1,
            0,
        )
        self.store.compare_and_set(record.approval_id, 0, approved)
        assert_reason(
            self,
            "concurrent_modification",
            self.store.compare_and_set,
            record.approval_id,
            0,
            rejected,
        )
        self.assertEqual(
            self.store.get(record.approval_id).status,
            ApprovalStatus.APPROVED,
        )

    def test_store_rejects_mismatched_or_invalid_replacements(self):
        record = self.store.submit(
            self.proposal, self.owner, CREATED
        )
        approved = approve(
            record,
            self.proposal,
            self.owner,
            self.identity,
            CREATED + 1,
            0,
        )
        assert_reason(
            self,
            "approval_mismatch",
            self.store.compare_and_set,
            record.approval_id,
            0,
            dataclasses.replace(approved, approval_id="0" * 64),
        )
        assert_reason(
            self,
            "invalid_revision",
            self.store.compare_and_set,
            record.approval_id,
            0,
            dataclasses.replace(approved, revision=2),
        )
        self.assertEqual(
            self.store.get(record.approval_id).status,
            ApprovalStatus.PENDING,
        )

    def test_consumption_is_single_use(self):
        record = self.store.submit(
            self.proposal, self.owner, CREATED
        )
        approved = approve(
            record,
            self.proposal,
            self.owner,
            self.identity,
            CREATED + 1,
            0,
        )
        self.store.compare_and_set(record.approval_id, 0, approved)
        consumed = consume(
            approved,
            self.proposal,
            self.owner,
            self.identity,
            CREATED + 2,
            1,
        )
        self.store.compare_and_set(record.approval_id, 1, consumed)
        self.assertEqual(
            self.store.get(record.approval_id).status,
            ApprovalStatus.CONSUMED,
        )
        assert_reason(
            self,
            "already_consumed",
            consume,
            consumed,
            self.proposal,
            self.owner,
            self.identity,
            CREATED + 3,
            2,
        )
        assert_reason(
            self,
            "concurrent_modification",
            self.store.compare_and_set,
            record.approval_id,
            1,
            consumed,
        )


if __name__ == "__main__":
    unittest.main()