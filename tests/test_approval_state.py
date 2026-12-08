"""P2 tests for the offline approval and audit state machine.

Local, secret-free tests with a fake in-memory store and fixed clocks. They do
not call GitHub, persist state, merge, or treat approval as merge authority.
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
    ApprovalRecord,
    ApprovalStatus,
    ApprovalValidationError,
    AuditEvent,
    OwnerPrincipal,
    approve,
    canonical_audit_event,
    compute_audit_event_digest,
    consume,
    create_approval,
    expire,
    reject,
    validate_owner,
    verify_audit_chain,
    verify_owner_binding,
)
from autonomous_dev_v2.proposal import (  # noqa: E402
    ActionType,
    ProposalIdentity,
    build_identity,
    build_proposal,
)


BASE = "a" * 40
HEAD = "b" * 40
OTHER_HEAD = "c" * 40
CHANGE_DIGEST = "d" * 64
MANIFEST_DIGEST = "e" * 64
CREATED = 1_700_000_000
EXPIRES = CREATED + 3600
REPOSITORY_ID = 123456789
OWNER = OwnerPrincipal(repository_id=REPOSITORY_ID, user_id=7, verified=True)
OTHER_USER = OwnerPrincipal(
    repository_id=REPOSITORY_ID, user_id=8, verified=True
)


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


def make_proposal(identity=None, created=CREATED, expires=EXPIRES):
    return build_proposal(identity or make_identity(), created, expires)


def assert_reason(test, reason, callable_, *args, **kwargs):
    with test.assertRaises(ApprovalValidationError) as caught:
        callable_(*args, **kwargs)
    test.assertEqual(caught.exception.reason, reason)


def resign(event, **changes):
    """Return a correctly signed copy, used to test audit validation."""

    values = {field.name: getattr(event, field.name)
              for field in dataclasses.fields(event)}
    values.update(changes)
    values["event_digest"] = ""
    unsigned = AuditEvent(**values)
    values["event_digest"] = compute_audit_event_digest(unsigned)
    return AuditEvent(**values)


class FakeApprovalStore:
    """In-memory fake adapter; durability and authority are not implied."""

    def __init__(self):
        self.records = {}
        self.events = {}
        self.identity_index = {}

    def submit(self, proposal, owner=OWNER, now=CREATED):
        record, event = create_approval(proposal, owner, now)
        proposal_id = record.proposal_id
        if proposal_id in self.records:
            raise ApprovalValidationError("replay")
        if record.identity_digest in self.identity_index:
            raise ApprovalValidationError("identity_reuse")
        self.records[proposal_id] = record
        self.events[proposal_id] = [event]
        self.identity_index[record.identity_digest] = proposal_id
        return record, event

    def _apply(self, proposal_id, function, *args, **kwargs):
        if proposal_id not in self.records:
            raise ApprovalValidationError("unknown_proposal")
        record, event = function(
            self.records[proposal_id],
            self.events[proposal_id][-1],
            *args,
            **kwargs,
        )
        self.records[proposal_id] = record
        self.events[proposal_id].append(event)
        return record, event

    def approve(self, proposal_id, **kwargs):
        return self._apply(proposal_id, approve, **kwargs)

    def reject(self, proposal_id, **kwargs):
        return self._apply(proposal_id, reject, **kwargs)

    def expire(self, proposal_id, **kwargs):
        return self._apply(proposal_id, expire, **kwargs)

    def consume(self, proposal_id, **kwargs):
        return self._apply(proposal_id, consume, **kwargs)


class ApprovalCreationTests(unittest.TestCase):
    def test_pending_record_and_genesis_event(self):
        proposal = make_proposal()
        record, event = create_approval(proposal, OWNER, CREATED)
        self.assertEqual(record.proposal, proposal)
        self.assertEqual(record.owner, OWNER)
        self.assertIs(record.status, ApprovalStatus.PENDING)
        self.assertEqual(record.revision, 0)
        self.assertEqual(record.submitted_at, CREATED)
        self.assertEqual(record.updated_at, CREATED)
        self.assertIsNone(record.decided_by)
        self.assertRegex(record.proposal_id, r"^[0-9a-f]{64}$")
        self.assertRegex(record.identity_digest, r"^[0-9a-f]{64}$")

        self.assertEqual(event.sequence, 0)
        self.assertIs(event.action, ApprovalAction.SUBMIT)
        self.assertIsNone(event.from_status)
        self.assertIs(event.to_status, ApprovalStatus.PENDING)
        self.assertEqual(event.owner, OWNER)
        self.assertIsNone(event.actor)
        self.assertEqual(event.occurred_at, CREATED)
        self.assertIsNone(event.previous_event_digest)
        self.assertRegex(event.event_digest, r"^[0-9a-f]{64}$")
        self.assertEqual(
            event.event_digest, compute_audit_event_digest(event)
        )
        self.assertTrue(verify_audit_chain((event,)))
        self.assertIn(APPROVAL_VERSION, canonical_audit_event(event))

    def test_owner_must_be_verified_and_in_repository(self):
        proposal = make_proposal()
        assert_reason(
            self,
            "unverified_owner",
            create_approval,
            proposal,
            OwnerPrincipal(REPOSITORY_ID, 7, False),
            CREATED,
        )
        assert_reason(
            self,
            "owner_repository_mismatch",
            create_approval,
            proposal,
            OwnerPrincipal(REPOSITORY_ID + 1, 7, True),
            CREATED,
        )
        for owner in (
            None,
            "owner",
            OwnerPrincipal(0, 7, True),
            OwnerPrincipal(REPOSITORY_ID, 0, True),
            OwnerPrincipal(True, 7, True),
            OwnerPrincipal(REPOSITORY_ID, 7, 1),
        ):
            with self.subTest(owner=owner):
                assert_reason(
                    self,
                    "invalid_owner",
                    create_approval,
                    proposal,
                    owner,
                    CREATED,
                )
        self.assertTrue(validate_owner(OWNER))

    def test_proposal_validity_is_required(self):
        proposal = make_proposal()
        assert_reason(
            self, "expired", create_approval, proposal, OWNER, EXPIRES
        )
        assert_reason(
            self, "not_yet_valid", create_approval, proposal, OWNER, CREATED - 1
        )
        assert_reason(
            self, "invalid_now", create_approval, proposal, OWNER, True
        )
        assert_reason(
            self, "invalid_proposal", create_approval, "proposal", OWNER, CREATED
        )

    def test_genesis_digest_binds_owner_and_time(self):
        proposal = make_proposal()
        _, first = create_approval(proposal, OWNER, CREATED)
        _, same = create_approval(proposal, OWNER, CREATED)
        _, later = create_approval(proposal, OWNER, CREATED + 1)
        self.assertEqual(first.event_digest, same.event_digest)
        self.assertNotEqual(first.event_digest, later.event_digest)
        self.assertEqual(
            canonical_audit_event(first), canonical_audit_event(same)
        )


class ApprovalDecisionTests(unittest.TestCase):
    def setUp(self):
        self.identity = make_identity()
        self.proposal = make_proposal(self.identity)
        self.record, self.event = create_approval(
            self.proposal, OWNER, CREATED
        )

    def approve(self, **overrides):
        values = {
            "expected_identity": self.identity,
            "actor": OWNER,
            "now": CREATED + 1,
            "expected_revision": 0,
        }
        values.update(overrides)
        return approve(self.record, self.event, **values)

    def reject(self, **overrides):
        values = {
            "expected_identity": self.identity,
            "actor": OWNER,
            "now": CREATED + 1,
            "expected_revision": 0,
        }
        values.update(overrides)
        return reject(self.record, self.event, **values)

    def test_approve_binds_exact_identity_and_appends_event(self):
        record, event = self.approve()
        self.assertIs(record.status, ApprovalStatus.APPROVED)
        self.assertEqual(record.revision, 1)
        self.assertEqual(record.decided_by, OWNER)
        self.assertEqual(record.updated_at, CREATED + 1)
        self.assertIs(event.action, ApprovalAction.APPROVE)
        self.assertIs(event.from_status, ApprovalStatus.PENDING)
        self.assertIs(event.to_status, ApprovalStatus.APPROVED)
        self.assertEqual(event.actor, OWNER)
        self.assertEqual(event.sequence, 1)
        self.assertEqual(event.previous_event_digest, self.event.event_digest)
        self.assertTrue(verify_audit_chain((self.event, event)))

    def test_reject_binds_exact_identity_and_appends_event(self):
        record, event = self.reject()
        self.assertIs(record.status, ApprovalStatus.REJECTED)
        self.assertEqual(record.revision, 1)
        self.assertEqual(record.decided_by, OWNER)
        self.assertIs(event.action, ApprovalAction.REJECT)
        self.assertIs(event.to_status, ApprovalStatus.REJECTED)
        self.assertTrue(verify_audit_chain((self.event, event)))

    def test_wrong_actor_is_rejected(self):
        assert_reason(
            self,
            "actor_mismatch",
            self.approve,
            actor=OTHER_USER,
        )
        assert_reason(
            self,
            "actor_mismatch",
            self.reject,
            actor=OTHER_USER,
        )

    def test_unverified_or_wrong_repository_actor_is_rejected(self):
        assert_reason(
            self,
            "unverified_actor",
            self.approve,
            actor=OwnerPrincipal(REPOSITORY_ID, 7, False),
        )
        assert_reason(
            self,
            "owner_repository_mismatch",
            self.approve,
            actor=OwnerPrincipal(REPOSITORY_ID + 1, 7, True),
        )
        assert_reason(
            self,
            "invalid_actor",
            self.approve,
            actor="owner",
        )

    def test_expected_owner_binding_is_checked_directly(self):
        identity = self.identity
        self.assertTrue(verify_owner_binding(OWNER, OWNER, identity))
        assert_reason(
            self,
            "actor_mismatch",
            verify_owner_binding,
            OWNER,
            OTHER_USER,
            identity,
        )
        assert_reason(
            self,
            "unverified_expected_owner",
            verify_owner_binding,
            OWNER,
            OwnerPrincipal(REPOSITORY_ID, 7, False),
            identity,
        )
        assert_reason(
            self,
            "owner_repository_mismatch",
            verify_owner_binding,
            OWNER,
            OwnerPrincipal(REPOSITORY_ID + 1, 7, True),
            identity,
        )
        assert_reason(
            self,
            "invalid_expected_owner",
            verify_owner_binding,
            OWNER,
            "owner",
            identity,
        )
        assert_reason(
            self,
            "invalid_identity",
            verify_owner_binding,
            OWNER,
            OWNER,
            "identity",
        )

    def test_wrong_core_identity_fields_are_rejected(self):
        wrong = {
            "repository_id": REPOSITORY_ID + 1,
            "target_branch": "release",
            "base_sha": "f" * 40,
            "pull_request_number": 43,
            "head_sha": OTHER_HEAD,
            "change_digest": "0" * 64,
            "policy_version": "v2-p1-2",
        }
        for field, value in wrong.items():
            with self.subTest(field=field):
                assert_reason(
                    self,
                    "identity_mismatch",
                    self.approve,
                    expected_identity=make_identity(**{field: value}),
                )
        assert_reason(
            self,
            "invalid_expected_identity",
            self.approve,
            expected_identity="identity",
        )

    def test_action_type_and_experiment_scope_are_bound(self):
        experiment_identity = make_experiment_identity()
        proposal = make_proposal(experiment_identity)
        record, event = create_approval(proposal, OWNER, CREATED)
        for field, value in {
            "experiment_manifest_digest": "1" * 64,
            "provider": "other",
            "maximum_amount": 250001,
            "currency": "EUR",
        }.items():
            with self.subTest(field=field):
                assert_reason(
                    self,
                    "identity_mismatch",
                    approve,
                    record,
                    event,
                    expected_identity=make_experiment_identity(
                        **{field: value}
                    ),
                    actor=OWNER,
                    now=CREATED + 1,
                    expected_revision=0,
                )
        merge_identity = make_identity()
        assert_reason(
            self,
            "identity_mismatch",
            approve,
            record,
            event,
            expected_identity=merge_identity,
            actor=OWNER,
            now=CREATED + 1,
            expected_revision=0,
        )

    def test_expired_and_not_yet_valid_decisions_are_rejected(self):
        assert_reason(
            self, "expired", self.approve, now=EXPIRES
        )
        assert_reason(
            self, "expired", self.reject, now=EXPIRES + 1
        )
        assert_reason(
            self, "not_yet_valid", self.approve, now=CREATED - 1
        )

    def test_duplicate_and_conflicting_decisions_are_rejected(self):
        approved, approve_event = self.approve()
        assert_reason(
            self,
            "duplicate_approval",
            approve,
            approved,
            approve_event,
            expected_identity=self.identity,
            actor=OWNER,
            now=CREATED + 2,
            expected_revision=1,
        )
        assert_reason(
            self,
            "already_approved",
            reject,
            approved,
            approve_event,
            expected_identity=self.identity,
            actor=OWNER,
            now=CREATED + 2,
            expected_revision=1,
        )

        rejected, reject_event = self.reject()
        assert_reason(
            self,
            "duplicate_rejection",
            reject,
            rejected,
            reject_event,
            expected_identity=self.identity,
            actor=OWNER,
            now=CREATED + 2,
            expected_revision=1,
        )
        assert_reason(
            self,
            "already_rejected",
            approve,
            rejected,
            reject_event,
            expected_identity=self.identity,
            actor=OWNER,
            now=CREATED + 2,
            expected_revision=1,
        )

    def test_stale_and_invalid_expected_revisions_are_rejected(self):
        assert_reason(
            self, "stale_revision", self.approve, expected_revision=1
        )
        assert_reason(
            self, "stale_revision", self.reject, expected_revision=2
        )
        for revision in (True, False, -1, 1.5, "0", None, 2 ** 63):
            with self.subTest(revision=revision):
                assert_reason(
                    self,
                    "invalid_expected_revision",
                    self.approve,
                    expected_revision=revision,
                )


class ExpireConsumeTests(unittest.TestCase):
    def setUp(self):
        self.identity = make_identity()
        self.proposal = make_proposal(self.identity)
        self.record, self.event = create_approval(
            self.proposal, OWNER, CREATED
        )

    def expire(self, record=None, event=None, **overrides):
        values = {
            "expected_identity": self.identity,
            "now": EXPIRES,
            "expected_revision": 0,
        }
        values.update(overrides)
        return expire(
            record or self.record, event or self.event, **values
        )

    def test_expire_pending_at_deadline(self):
        record, event = self.expire()
        self.assertIs(record.status, ApprovalStatus.EXPIRED)
        self.assertEqual(record.revision, 1)
        self.assertIsNone(record.decided_by)
        self.assertIs(event.action, ApprovalAction.EXPIRE)
        self.assertIs(event.from_status, ApprovalStatus.PENDING)
        self.assertIs(event.to_status, ApprovalStatus.EXPIRED)
        self.assertIsNone(event.actor)
        self.assertTrue(verify_audit_chain((self.event, event)))
        assert_reason(
            self,
            "already_expired",
            expire,
            record,
            event,
            expected_identity=self.identity,
            now=EXPIRES + 1,
            expected_revision=1,
        )

    def test_expire_approved_preserves_decider(self):
        approved, approved_event = approve(
            self.record,
            self.event,
            expected_identity=self.identity,
            actor=OWNER,
            now=CREATED + 1,
            expected_revision=0,
        )
        expired, event = self.expire(
            record=approved, event=approved_event, expected_revision=1
        )
        self.assertIs(expired.status, ApprovalStatus.EXPIRED)
        self.assertEqual(expired.decided_by, OWNER)
        self.assertIs(event.from_status, ApprovalStatus.APPROVED)
        self.assertTrue(verify_audit_chain((self.event, approved_event, event)))

    def test_expire_requires_deadline_and_nonterminal_state(self):
        assert_reason(
            self,
            "not_expired",
            self.expire,
            now=EXPIRES - 1,
        )
        assert_reason(
            self,
            "not_yet_valid",
            self.expire,
            now=CREATED - 1,
        )
        rejected, rejected_event = reject(
            self.record,
            self.event,
            expected_identity=self.identity,
            actor=OWNER,
            now=CREATED + 1,
            expected_revision=0,
        )
        assert_reason(
            self,
            "invalid_transition",
            expire,
            rejected,
            rejected_event,
            expected_identity=self.identity,
            now=EXPIRES,
            expected_revision=1,
        )
        assert_reason(
            self,
            "stale_revision",
            self.expire,
            expected_revision=1,
        )
        assert_reason(
            self,
            "identity_mismatch",
            self.expire,
            expected_identity=make_identity(head_sha=OTHER_HEAD),
        )

    def test_consume_requires_approval_and_is_single_use(self):
        assert_reason(
            self,
            "not_approved",
            consume,
            self.record,
            self.event,
            expected_identity=self.identity,
            actor=OWNER,
            now=CREATED + 1,
            expected_revision=0,
        )
        approved, approved_event = approve(
            self.record,
            self.event,
            expected_identity=self.identity,
            actor=OWNER,
            now=CREATED + 1,
            expected_revision=0,
        )
        assert_reason(
            self,
            "stale_revision",
            consume,
            approved,
            approved_event,
            expected_identity=self.identity,
            actor=OWNER,
            now=CREATED + 2,
            expected_revision=0,
        )
        consumed, consumed_event = consume(
            approved,
            approved_event,
            expected_identity=self.identity,
            actor=OWNER,
            now=CREATED + 2,
            expected_revision=1,
        )
        self.assertIs(consumed.status, ApprovalStatus.CONSUMED)
        self.assertEqual(consumed.revision, 2)
        self.assertEqual(consumed.decided_by, OWNER)
        self.assertIs(consumed_event.action, ApprovalAction.CONSUME)
        self.assertIs(consumed_event.from_status, ApprovalStatus.APPROVED)
        self.assertIs(consumed_event.to_status, ApprovalStatus.CONSUMED)
        self.assertTrue(
            verify_audit_chain(
                (self.event, approved_event, consumed_event)
            )
        )
        assert_reason(
            self,
            "already_consumed",
            consume,
            consumed,
            consumed_event,
            expected_identity=self.identity,
            actor=OWNER,
            now=CREATED + 3,
            expected_revision=2,
        )
        assert_reason(
            self,
            "invalid_transition",
            expire,
            consumed,
            consumed_event,
            expected_identity=self.identity,
            now=EXPIRES,
            expected_revision=2,
        )
        assert_reason(
            self,
            "expired",
            consume,
            approved,
            approved_event,
            expected_identity=self.identity,
            actor=OWNER,
            now=EXPIRES,
            expected_revision=1,
        )


class AuditChainTests(unittest.TestCase):
    def setUp(self):
        self.identity = make_identity()
        self.proposal = make_proposal(self.identity)
        self.record, self.submitted = create_approval(
            self.proposal, OWNER, CREATED
        )
        self.approved, self.approved_event = approve(
            self.record,
            self.submitted,
            expected_identity=self.identity,
            actor=OWNER,
            now=CREATED + 1,
            expected_revision=0,
        )
        self.consumed, self.consumed_event = consume(
            self.approved,
            self.approved_event,
            expected_identity=self.identity,
            actor=OWNER,
            now=CREATED + 2,
            expected_revision=1,
        )
        self.chain = (
            self.submitted,
            self.approved_event,
            self.consumed_event,
        )

    def test_valid_chain_and_empty_log(self):
        self.assertTrue(verify_audit_chain(self.chain))
        self.assertTrue(verify_audit_chain(()))
        self.assertTrue(verify_audit_chain(list(self.chain)))

    def test_malformed_logs_are_rejected(self):
        for events in (None, "events", {}):
            with self.subTest(events=type(events).__name__):
                assert_reason(
                    self, "invalid_audit_log", verify_audit_chain, events
                )
        assert_reason(
            self,
            "invalid_audit_event",
            verify_audit_chain,
            [self.submitted, "event"],
        )

    def test_malformed_embedded_fields_are_rejected(self):
        bad_proposal = dataclasses.replace(
            self.submitted, proposal="not-a-proposal"
        )
        assert_reason(
            self,
            "invalid_proposal",
            verify_audit_chain,
            (bad_proposal,),
        )
        bad_previous = dataclasses.replace(
            self.submitted, previous_event_digest="X" * 64
        )
        assert_reason(
            self,
            "invalid_previous_event_digest",
            verify_audit_chain,
            (bad_previous,),
        )

    def test_tampered_event_is_detected(self):
        tampered = dataclasses.replace(
            self.approved_event, occurred_at=CREATED + 99
        )
        assert_reason(
            self,
            "invalid_audit_digest",
            verify_audit_chain,
            (self.submitted, tampered, self.consumed_event),
        )
        object.__setattr__(self.approved_event, "occurred_at", CREATED + 99)
        try:
            assert_reason(
                self,
                "invalid_audit_digest",
                verify_audit_chain,
                (self.submitted, self.approved_event),
            )
        finally:
            object.__setattr__(
                self.approved_event, "occurred_at", CREATED + 1
            )

    def test_reordered_and_broken_links_are_detected(self):
        assert_reason(
            self,
            "invalid_audit_sequence",
            verify_audit_chain,
            (self.approved_event, self.submitted, self.consumed_event),
        )
        broken = resign(
            self.consumed_event,
            previous_event_digest="0" * 64,
        )
        assert_reason(
            self,
            "broken_audit_chain",
            verify_audit_chain,
            (self.submitted, self.approved_event, broken),
        )
        assert_reason(
            self,
            "invalid_audit_sequence",
            verify_audit_chain,
            (self.submitted, self.consumed_event),
        )

    def test_cross_proposal_splice_is_rejected(self):
        other = make_identity(pull_request_number=43)
        other_record, other_event = create_approval(
            make_proposal(other), OWNER, CREATED
        )
        self.assertNotEqual(other_record.proposal_id, self.record.proposal_id)
        # A raw second-proposal event is rejected for its sequence/link.
        assert_reason(
            self,
            "invalid_audit_sequence",
            verify_audit_chain,
            (self.submitted, other_event),
        )
        # Re-signing and re-linking it still cannot splice another proposal
        # into this audit history.
        spliced = resign(
            other_event,
            sequence=1,
            previous_event_digest=self.submitted.event_digest,
        )
        assert_reason(
            self,
            "audit_binding_mismatch",
            verify_audit_chain,
            (self.submitted, spliced),
        )

    def test_invalid_signed_transition_is_rejected(self):
        bad = resign(
            self.approved_event,
            action=ApprovalAction.APPROVE,
            from_status=ApprovalStatus.REJECTED,
            to_status=ApprovalStatus.APPROVED,
        )
        assert_reason(
            self,
            "invalid_audit_transition",
            verify_audit_chain,
            (self.submitted, bad),
        )
        bad_actor = resign(self.approved_event, actor=OTHER_USER)
        assert_reason(
            self,
            "invalid_audit_actor",
            verify_audit_chain,
            (self.submitted, bad_actor),
        )
        bad_submit = resign(
            self.submitted,
            action=ApprovalAction.APPROVE,
            to_status=ApprovalStatus.APPROVED,
        )
        assert_reason(
            self,
            "invalid_audit_transition",
            verify_audit_chain,
            (bad_submit,),
        )


class FakeApprovalStoreTests(unittest.TestCase):
    def setUp(self):
        self.store = FakeApprovalStore()
        self.identity = make_identity()
        self.proposal = make_proposal(self.identity)

    def test_submit_replay_and_identity_reuse(self):
        record, event = self.store.submit(self.proposal)
        self.assertEqual(len(self.store.records), 1)
        self.assertEqual(len(self.store.events[record.proposal_id]), 1)
        assert_reason(
            self,
            "replay",
            self.store.submit,
            self.proposal,
        )
        renewed = make_proposal(
            self.identity, created=CREATED + 1, expires=EXPIRES + 1
        )
        self.assertNotEqual(
            self.proposal.proposal_id, renewed.proposal_id
        )
        assert_reason(
            self,
            "identity_reuse",
            self.store.submit,
            renewed,
            now=CREATED + 1,
        )
        self.assertEqual(len(self.store.records), 1)
        self.assertEqual(len(self.store.events[record.proposal_id]), 1)

    def test_unknown_proposal_is_rejected(self):
        assert_reason(
            self,
            "unknown_proposal",
            self.store.approve,
            "0" * 64,
            expected_identity=self.identity,
            actor=OWNER,
            now=CREATED,
            expected_revision=0,
        )

    def test_failed_transition_does_not_mutate_store(self):
        record, _ = self.store.submit(self.proposal)
        before = self.store.records[record.proposal_id]
        assert_reason(
            self,
            "actor_mismatch",
            self.store.approve,
            record.proposal_id,
            expected_identity=self.identity,
            actor=OTHER_USER,
            now=CREATED + 1,
            expected_revision=0,
        )
        self.assertEqual(self.store.records[record.proposal_id], before)
        self.assertEqual(len(self.store.events[record.proposal_id]), 1)

    def test_concurrent_approve_and_reject_conflict(self):
        record, _ = self.store.submit(self.proposal)
        # Both callers read pending revision 0. Approval wins; rejection of
        # the same base revision must not overwrite it.
        approved, _ = self.store.approve(
            record.proposal_id,
            expected_identity=self.identity,
            actor=OWNER,
            now=CREATED + 1,
            expected_revision=0,
        )
        assert_reason(
            self,
            "already_approved",
            self.store.reject,
            record.proposal_id,
            expected_identity=self.identity,
            actor=OWNER,
            now=CREATED + 1,
            expected_revision=0,
        )
        self.assertIs(
            self.store.records[record.proposal_id].status,
            ApprovalStatus.APPROVED,
        )
        self.assertEqual(
            self.store.records[record.proposal_id].revision, 1
        )
        self.assertEqual(len(self.store.events[record.proposal_id]), 2)
        self.assertTrue(
            verify_audit_chain(self.store.events[record.proposal_id])
        )
        self.assertEqual(approved.decided_by, OWNER)

    def test_full_history_is_exact_and_ordered(self):
        record, _ = self.store.submit(self.proposal)
        self.store.approve(
            record.proposal_id,
            expected_identity=self.identity,
            actor=OWNER,
            now=CREATED + 1,
            expected_revision=0,
        )
        self.store.consume(
            record.proposal_id,
            expected_identity=self.identity,
            actor=OWNER,
            now=CREATED + 2,
            expected_revision=1,
        )
        events = self.store.events[record.proposal_id]
        self.assertEqual(
            [event.action for event in events],
            [
                ApprovalAction.SUBMIT,
                ApprovalAction.APPROVE,
                ApprovalAction.CONSUME,
            ],
        )
        self.assertEqual(
            [event.to_status for event in events],
            [
                ApprovalStatus.PENDING,
                ApprovalStatus.APPROVED,
                ApprovalStatus.CONSUMED,
            ],
        )
        self.assertTrue(verify_audit_chain(events))
        self.assertIs(
            self.store.records[record.proposal_id].status,
            ApprovalStatus.CONSUMED,
        )


class ValidationTests(unittest.TestCase):
    def setUp(self):
        self.identity = make_identity()
        self.proposal = make_proposal(self.identity)
        self.record, self.event = create_approval(
            self.proposal, OWNER, CREATED
        )

    def test_invalid_records_fail_closed(self):
        for record in (
            None,
            "record",
            dataclasses.replace(self.record, status="pending"),
            dataclasses.replace(self.record, revision=True),
            dataclasses.replace(self.record, submitted_at=-1),
            dataclasses.replace(self.record, updated_at=1.5),
            dataclasses.replace(self.record, decided_by=OWNER),
            dataclasses.replace(
                self.record,
                owner=OwnerPrincipal(REPOSITORY_ID, 7, False),
            ),
            dataclasses.replace(
                self.record,
                owner=OwnerPrincipal(REPOSITORY_ID + 1, 7, True),
            ),
            dataclasses.replace(self.record, decided_by="owner"),
        ):
            with self.subTest(record=record):
                with self.assertRaises(ApprovalValidationError):
                    approve(
                        record,
                        self.event,
                        expected_identity=self.identity,
                        actor=OWNER,
                        now=CREATED + 1,
                        expected_revision=0,
                    )

        approved, approved_event = approve(
            self.record,
            self.event,
            expected_identity=self.identity,
            actor=OWNER,
            now=CREATED + 1,
            expected_revision=0,
        )
        assert_reason(
            self,
            "invalid_record_state",
            approve,
            dataclasses.replace(approved, decided_by=None),
            approved_event,
            expected_identity=self.identity,
            actor=OWNER,
            now=CREATED + 2,
            expected_revision=1,
        )

    def test_invalid_previous_events_fail_closed(self):
        assert_reason(
            self,
            "invalid_previous_event",
            approve,
            self.record,
            "event",
            expected_identity=self.identity,
            actor=OWNER,
            now=CREATED + 1,
            expected_revision=0,
        )
        tampered = dataclasses.replace(self.event, occurred_at=CREATED + 1)
        assert_reason(
            self,
            "invalid_previous_event",
            approve,
            self.record,
            tampered,
            expected_identity=self.identity,
            actor=OWNER,
            now=CREATED + 1,
            expected_revision=0,
        )
        other = make_identity(pull_request_number=43)
        _, other_event = create_approval(
            make_proposal(other), OWNER, CREATED
        )
        assert_reason(
            self,
            "audit_binding_mismatch",
            approve,
            self.record,
            other_event,
            expected_identity=self.identity,
            actor=OWNER,
            now=CREATED + 1,
            expected_revision=0,
        )
        approved, approved_event = approve(
            self.record,
            self.event,
            expected_identity=self.identity,
            actor=OWNER,
            now=CREATED + 1,
            expected_revision=0,
        )
        assert_reason(
            self,
            "audit_state_mismatch",
            consume,
            approved,
            self.event,
            expected_identity=self.identity,
            actor=OWNER,
            now=CREATED + 2,
            expected_revision=1,
        )


if __name__ == "__main__":
    unittest.main()