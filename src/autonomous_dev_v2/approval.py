"""Pure approval and append-only audit state machine for V2 (P2).

This module binds an immutable proposal to one verified owner principal and
models explicit pending/approved/rejected/expired/consumed states. Every
transition requires the exact proposal identity and an optimistic expected
revision, and produces a hash-chained audit event. It is offline and
in-memory only: it does not call GitHub, persist state, merge, verify a real
user, or grant authority. Approval is a prerequisite for a future merge
controller; it is never merge authority itself.

``OwnerPrincipal`` is a typed trust boundary. A future authenticated adapter
must construct it only after verifying the owner through an enrolled channel;
candidate code, PR text and display names are not verification. Records and
events are frozen, but the in-memory fake store used by callers is not durable
or tamper-proof. A production adapter must persist transitions atomically,
protect the audit head, and re-check every binding immediately before action.
"""

from dataclasses import dataclass
from enum import Enum
import hashlib
import hmac
import json
import re
from typing import Optional, Tuple

from .proposal import (
    Proposal,
    ProposalIdentity,
    ProposalValidationError,
    canonical_proposal,
    compute_identity_digest,
    compute_proposal_id,
    validate_identity,
    validate_proposal,
    verify_identity_binding,
    verify_proposal_binding,
)


APPROVAL_VERSION = "v2-p2-approval-1"

_MAX_INT64 = 2 ** 63 - 1
_DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")


class ApprovalStatus(str, Enum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    EXPIRED = "expired"
    CONSUMED = "consumed"


class ApprovalAction(str, Enum):
    SUBMIT = "submit"
    APPROVE = "approve"
    REJECT = "reject"
    EXPIRE = "expire"
    CONSUME = "consume"


@dataclass(frozen=True)
class OwnerPrincipal:
    """Typed owner identity assertion supplied by a trusted auth adapter.

    ``verified`` must only be true after authenticated enrollment. The state
    machine additionally requires an exact repository and user binding; it
    does not trust display names or author claims.
    """

    repository_id: int
    user_id: int
    verified: bool


@dataclass(frozen=True)
class ApprovalRecord:
    """Immutable state of one proposal's approval."""

    proposal: Proposal
    owner: OwnerPrincipal
    status: ApprovalStatus
    revision: int
    submitted_at: int
    updated_at: int
    decided_by: Optional[OwnerPrincipal] = None

    @property
    def proposal_id(self):
        return compute_proposal_id(self.proposal)

    @property
    def identity_digest(self):
        return compute_identity_digest(self.proposal.identity)


@dataclass(frozen=True)
class AuditEvent:
    """One append-only, hash-chained transition for a single proposal."""

    sequence: int
    action: ApprovalAction
    proposal: Proposal
    from_status: Optional[ApprovalStatus]
    to_status: ApprovalStatus
    owner: OwnerPrincipal
    actor: Optional[OwnerPrincipal]
    occurred_at: int
    previous_event_digest: Optional[str]
    event_digest: str

    @property
    def proposal_id(self):
        return compute_proposal_id(self.proposal)

    @property
    def identity_digest(self):
        return compute_identity_digest(self.proposal.identity)


class ApprovalValidationError(ValueError):
    """Fail-closed rejection carrying a stable reason code."""

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def _require_int(value, reason, minimum=0, maximum=_MAX_INT64):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ApprovalValidationError(reason)


def _canonical_json(value):
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    )


def _digest_text(value):
    return hashlib.sha256(value.encode("ascii")).hexdigest()


def _is_digest(value):
    return isinstance(value, str) and _DIGEST_RE.fullmatch(value) is not None


def _owner_payload(owner):
    return {
        "repository_id": owner.repository_id,
        "user_id": owner.user_id,
        "verified": owner.verified,
    }


def _validate_owner(owner, reason):
    if not isinstance(owner, OwnerPrincipal):
        raise ApprovalValidationError(reason)
    _require_int(owner.repository_id, reason, 1, _MAX_INT64)
    _require_int(owner.user_id, reason, 1, _MAX_INT64)
    if type(owner.verified) is not bool:
        raise ApprovalValidationError(reason)
    return True


def validate_owner(owner):
    """Validate a typed owner principal without trusting its assertion."""

    return _validate_owner(owner, "invalid_owner")


def _validate_identity_or_raise(identity):
    try:
        return validate_identity(identity)
    except ProposalValidationError as exc:
        raise ApprovalValidationError(exc.reason) from exc


def _validate_proposal_or_raise(proposal, now=None):
    try:
        return validate_proposal(proposal, now=now)
    except ProposalValidationError as exc:
        raise ApprovalValidationError(exc.reason) from exc


def _verify_identity_or_raise(proposal, expected_identity, now=None):
    try:
        return verify_proposal_binding(proposal, expected_identity, now=now)
    except ProposalValidationError as exc:
        raise ApprovalValidationError(exc.reason) from exc


def verify_owner_binding(actor, expected_owner, identity):
    """Require an authenticated actor to be the bound repository owner.

    The expected owner comes from trusted enrollment and the actor from a
    trusted authentication adapter. Both must be verified and match the
    immutable numeric user ID and repository. A match authorizes only the
    bound proposal transition, never a merge by itself.
    """

    _validate_owner(actor, "invalid_actor")
    _validate_owner(expected_owner, "invalid_expected_owner")
    _validate_identity_or_raise(identity)
    if (
        actor.repository_id != identity.repository_id
        or expected_owner.repository_id != identity.repository_id
    ):
        raise ApprovalValidationError("owner_repository_mismatch")
    if not expected_owner.verified:
        raise ApprovalValidationError("unverified_expected_owner")
    if not actor.verified:
        raise ApprovalValidationError("unverified_actor")
    if actor.user_id != expected_owner.user_id:
        raise ApprovalValidationError("actor_mismatch")
    return True


def _event_payload(event):
    try:
        proposal = json.loads(canonical_proposal(event.proposal))
    except ProposalValidationError as exc:
        raise ApprovalValidationError(exc.reason) from exc
    return {
        "action": event.action.value,
        "actor": None if event.actor is None else _owner_payload(event.actor),
        "from_status": (
            None if event.from_status is None else event.from_status.value
        ),
        "occurred_at": event.occurred_at,
        "owner": _owner_payload(event.owner),
        "previous_event_digest": event.previous_event_digest,
        "proposal": proposal,
        "sequence": event.sequence,
        "to_status": event.to_status.value,
        "version": APPROVAL_VERSION,
    }


def canonical_audit_event(event):
    """Return the canonical signed content of an audit event."""

    if not isinstance(event, AuditEvent):
        raise ApprovalValidationError("invalid_audit_event")
    if not isinstance(event.action, ApprovalAction):
        raise ApprovalValidationError("invalid_audit_action")
    if event.from_status is not None and not isinstance(
        event.from_status, ApprovalStatus
    ):
        raise ApprovalValidationError("invalid_audit_status")
    if not isinstance(event.to_status, ApprovalStatus):
        raise ApprovalValidationError("invalid_audit_status")
    _validate_owner(event.owner, "invalid_audit_owner")
    if event.actor is not None:
        _validate_owner(event.actor, "invalid_audit_actor")
    _require_int(event.sequence, "invalid_audit_sequence")
    _require_int(event.occurred_at, "invalid_audit_timestamp")
    if event.previous_event_digest is not None and not _is_digest(
        event.previous_event_digest
    ):
        raise ApprovalValidationError("invalid_previous_event_digest")
    return _canonical_json(_event_payload(event))


def compute_audit_event_digest(event):
    """Return the SHA-256 digest of the canonical audit event content."""

    return _digest_text(canonical_audit_event(event))


def _make_event(
    *,
    sequence,
    action,
    proposal,
    from_status,
    to_status,
    owner,
    actor,
    occurred_at,
    previous_event_digest,
):
    event = AuditEvent(
        sequence=sequence,
        action=action,
        proposal=proposal,
        from_status=from_status,
        to_status=to_status,
        owner=owner,
        actor=actor,
        occurred_at=occurred_at,
        previous_event_digest=previous_event_digest,
        event_digest=""
    )
    digest = compute_audit_event_digest(event)
    return AuditEvent(
        sequence=sequence,
        action=action,
        proposal=proposal,
        from_status=from_status,
        to_status=to_status,
        owner=owner,
        actor=actor,
        occurred_at=occurred_at,
        previous_event_digest=previous_event_digest,
        event_digest=digest,
    )


def _validate_record(record):
    if not isinstance(record, ApprovalRecord):
        raise ApprovalValidationError("invalid_record")
    _validate_proposal_or_raise(record.proposal)
    _validate_owner(record.owner, "invalid_record_owner")
    if not record.owner.verified:
        raise ApprovalValidationError("unverified_record_owner")
    if record.owner.repository_id != record.proposal.identity.repository_id:
        raise ApprovalValidationError("owner_repository_mismatch")
    if not isinstance(record.status, ApprovalStatus):
        raise ApprovalValidationError("invalid_record_status")
    _require_int(record.revision, "invalid_record_revision")
    _require_int(record.submitted_at, "invalid_submitted_at")
    _require_int(record.updated_at, "invalid_updated_at")
    if record.decided_by is not None:
        _validate_owner(record.decided_by, "invalid_decided_by")
    if record.status is ApprovalStatus.PENDING and record.decided_by is not None:
        raise ApprovalValidationError("invalid_record_state")
    if record.status in (
        ApprovalStatus.APPROVED,
        ApprovalStatus.REJECTED,
        ApprovalStatus.CONSUMED,
    ) and record.decided_by is None:
        raise ApprovalValidationError("invalid_record_state")
    return True


def _validate_previous_event(record, previous_event):
    if not isinstance(previous_event, AuditEvent):
        raise ApprovalValidationError("invalid_previous_event")
    if not _is_digest(previous_event.event_digest) or not hmac.compare_digest(
        previous_event.event_digest,
        compute_audit_event_digest(previous_event),
    ):
        raise ApprovalValidationError("invalid_previous_event")
    if (
        previous_event.proposal_id != record.proposal_id
        or previous_event.identity_digest != record.identity_digest
    ):
        raise ApprovalValidationError("audit_binding_mismatch")
    if (
        previous_event.sequence != record.revision
        or previous_event.to_status is not record.status
    ):
        raise ApprovalValidationError("audit_state_mismatch")
    return True


def _require_revision(expected_revision, actual_revision):
    _require_int(expected_revision, "invalid_expected_revision")
    if expected_revision != actual_revision:
        raise ApprovalValidationError("stale_revision")


def create_approval(proposal, owner, now):
    """Open a pending approval bound to ``owner`` and return record + event.

    ``owner`` must be a verified principal for the proposal's immutable
    repository ID. The returned event is the genesis of the audit chain.
    """

    _validate_proposal_or_raise(proposal, now=now)
    _validate_owner(owner, "invalid_owner")
    if owner.repository_id != proposal.identity.repository_id:
        raise ApprovalValidationError("owner_repository_mismatch")
    if not owner.verified:
        raise ApprovalValidationError("unverified_owner")
    record = ApprovalRecord(
        proposal=proposal,
        owner=owner,
        status=ApprovalStatus.PENDING,
        revision=0,
        submitted_at=now,
        updated_at=now,
        decided_by=None,
    )
    event = _make_event(
        sequence=0,
        action=ApprovalAction.SUBMIT,
        proposal=proposal,
        from_status=None,
        to_status=ApprovalStatus.PENDING,
        owner=owner,
        actor=None,
        occurred_at=now,
        previous_event_digest=None,
    )
    return record, event


def _decide(
    record,
    previous_event,
    *,
    expected_identity,
    actor,
    now,
    expected_revision,
    approving,
):
    _validate_record(record)
    _validate_previous_event(record, previous_event)
    _verify_identity_or_raise(record.proposal, expected_identity, now=now)
    verify_owner_binding(actor, record.owner, record.proposal.identity)

    if approving:
        if record.status is ApprovalStatus.APPROVED:
            if record.decided_by == actor:
                raise ApprovalValidationError("duplicate_approval")
            raise ApprovalValidationError("conflicting_approval")
        if record.status is ApprovalStatus.REJECTED:
            raise ApprovalValidationError("already_rejected")
        if record.status is ApprovalStatus.EXPIRED:
            raise ApprovalValidationError("expired")
        if record.status is ApprovalStatus.CONSUMED:
            raise ApprovalValidationError("already_consumed")
        if record.status is not ApprovalStatus.PENDING:
            raise ApprovalValidationError("invalid_transition")
        new_status = ApprovalStatus.APPROVED
        action = ApprovalAction.APPROVE
    else:
        if record.status is ApprovalStatus.REJECTED:
            if record.decided_by == actor:
                raise ApprovalValidationError("duplicate_rejection")
            raise ApprovalValidationError("conflicting_rejection")
        if record.status is ApprovalStatus.APPROVED:
            raise ApprovalValidationError("already_approved")
        if record.status is ApprovalStatus.EXPIRED:
            raise ApprovalValidationError("expired")
        if record.status is ApprovalStatus.CONSUMED:
            raise ApprovalValidationError("already_consumed")
        if record.status is not ApprovalStatus.PENDING:
            raise ApprovalValidationError("invalid_transition")
        new_status = ApprovalStatus.REJECTED
        action = ApprovalAction.REJECT

    _require_revision(expected_revision, record.revision)
    new_record = ApprovalRecord(
        proposal=record.proposal,
        owner=record.owner,
        status=new_status,
        revision=record.revision + 1,
        submitted_at=record.submitted_at,
        updated_at=now,
        decided_by=actor,
    )
    event = _make_event(
        sequence=previous_event.sequence + 1,
        action=action,
        proposal=record.proposal,
        from_status=record.status,
        to_status=new_status,
        owner=record.owner,
        actor=actor,
        occurred_at=now,
        previous_event_digest=previous_event.event_digest,
    )
    return new_record, event


def approve(
    record,
    previous_event,
    *,
    expected_identity,
    actor,
    now,
    expected_revision,
):
    """Approve a pending, unexpired proposal for the exact bound identity."""

    return _decide(
        record,
        previous_event,
        expected_identity=expected_identity,
        actor=actor,
        now=now,
        expected_revision=expected_revision,
        approving=True,
    )


def reject(
    record,
    previous_event,
    *,
    expected_identity,
    actor,
    now,
    expected_revision,
):
    """Reject a pending, unexpired proposal for the exact bound identity."""

    return _decide(
        record,
        previous_event,
        expected_identity=expected_identity,
        actor=actor,
        now=now,
        expected_revision=expected_revision,
        approving=False,
    )


def expire(record, previous_event, *, expected_identity, now, expected_revision):
    """Mark a pending or approved proposal expired at/after its deadline.

    Expiry is a system transition and needs no actor. It cannot shorten a
    proposal's validity window or resurrect a terminal decision.
    """

    _validate_record(record)
    _validate_previous_event(record, previous_event)
    try:
        verify_identity_binding(record.proposal.identity, expected_identity)
    except ProposalValidationError as exc:
        raise ApprovalValidationError(exc.reason) from exc
    _require_int(now, "invalid_now")

    if record.status is ApprovalStatus.EXPIRED:
        raise ApprovalValidationError("already_expired")
    if record.status in (ApprovalStatus.REJECTED, ApprovalStatus.CONSUMED):
        raise ApprovalValidationError("invalid_transition")
    if record.status not in (ApprovalStatus.PENDING, ApprovalStatus.APPROVED):
        raise ApprovalValidationError("invalid_transition")
    if now < record.proposal.created_at:
        raise ApprovalValidationError("not_yet_valid")
    if now < record.proposal.expires_at:
        raise ApprovalValidationError("not_expired")
    _require_revision(expected_revision, record.revision)

    new_record = ApprovalRecord(
        proposal=record.proposal,
        owner=record.owner,
        status=ApprovalStatus.EXPIRED,
        revision=record.revision + 1,
        submitted_at=record.submitted_at,
        updated_at=now,
        decided_by=record.decided_by,
    )
    event = _make_event(
        sequence=previous_event.sequence + 1,
        action=ApprovalAction.EXPIRE,
        proposal=record.proposal,
        from_status=record.status,
        to_status=ApprovalStatus.EXPIRED,
        owner=record.owner,
        actor=None,
        occurred_at=now,
        previous_event_digest=previous_event.event_digest,
    )
    return new_record, event


def consume(
    record,
    previous_event,
    *,
    expected_identity,
    actor,
    now,
    expected_revision,
):
    """Consume an approved proposal exactly once for the bound identity.

    Consumption records that a future trusted controller used the approval;
    it does not perform or authorize the underlying action. Requiring the
    bound owner here is a deliberate fail-safe until an executor principal is
    separately designed and reviewed.
    """

    _validate_record(record)
    _validate_previous_event(record, previous_event)
    _verify_identity_or_raise(record.proposal, expected_identity, now=now)
    verify_owner_binding(actor, record.owner, record.proposal.identity)

    if record.status is ApprovalStatus.CONSUMED:
        raise ApprovalValidationError("already_consumed")
    if record.status is ApprovalStatus.EXPIRED:
        raise ApprovalValidationError("expired")
    if record.status is ApprovalStatus.REJECTED:
        raise ApprovalValidationError("rejected")
    if record.status is ApprovalStatus.PENDING:
        raise ApprovalValidationError("not_approved")
    if record.status is not ApprovalStatus.APPROVED:
        raise ApprovalValidationError("invalid_transition")
    _require_revision(expected_revision, record.revision)

    new_record = ApprovalRecord(
        proposal=record.proposal,
        owner=record.owner,
        status=ApprovalStatus.CONSUMED,
        revision=record.revision + 1,
        submitted_at=record.submitted_at,
        updated_at=now,
        decided_by=record.decided_by,
    )
    event = _make_event(
        sequence=previous_event.sequence + 1,
        action=ApprovalAction.CONSUME,
        proposal=record.proposal,
        from_status=record.status,
        to_status=ApprovalStatus.CONSUMED,
        owner=record.owner,
        actor=actor,
        occurred_at=now,
        previous_event_digest=previous_event.event_digest,
    )
    return new_record, event


def _verify_audit_transition(event, previous):
    action = event.action
    from_status = event.from_status
    to_status = event.to_status
    if action is ApprovalAction.SUBMIT:
        if previous is not None or from_status is not None:
            raise ApprovalValidationError("invalid_audit_transition")
        if to_status is not ApprovalStatus.PENDING or event.actor is not None:
            raise ApprovalValidationError("invalid_audit_transition")
    elif action is ApprovalAction.APPROVE:
        if from_status is not ApprovalStatus.PENDING:
            raise ApprovalValidationError("invalid_audit_transition")
        if to_status is not ApprovalStatus.APPROVED or event.actor is None:
            raise ApprovalValidationError("invalid_audit_transition")
    elif action is ApprovalAction.REJECT:
        if from_status is not ApprovalStatus.PENDING:
            raise ApprovalValidationError("invalid_audit_transition")
        if to_status is not ApprovalStatus.REJECTED or event.actor is None:
            raise ApprovalValidationError("invalid_audit_transition")
    elif action is ApprovalAction.EXPIRE:
        if from_status not in (ApprovalStatus.PENDING, ApprovalStatus.APPROVED):
            raise ApprovalValidationError("invalid_audit_transition")
        if to_status is not ApprovalStatus.EXPIRED or event.actor is not None:
            raise ApprovalValidationError("invalid_audit_transition")
    elif action is ApprovalAction.CONSUME:
        if from_status is not ApprovalStatus.APPROVED:
            raise ApprovalValidationError("invalid_audit_transition")
        if to_status is not ApprovalStatus.CONSUMED or event.actor is None:
            raise ApprovalValidationError("invalid_audit_transition")
    else:
        raise ApprovalValidationError("invalid_audit_action")
    if previous is not None and from_status is not previous.to_status:
        raise ApprovalValidationError("invalid_audit_transition")
    if event.actor is not None:
        if not event.owner.verified or not event.actor.verified:
            raise ApprovalValidationError("invalid_audit_actor")
        if event.actor != event.owner:
            raise ApprovalValidationError("invalid_audit_actor")


def verify_audit_chain(events: Tuple[AuditEvent, ...]):
    """Verify one proposal's append-only audit chain and transition shape.

    The input must be an ordered tuple/list of events for a single proposal.
    Returns True or raises ``ApprovalValidationError``. This detects malformed
    events, broken hash links, reordering, cross-proposal splicing and invalid
    status transitions. It does not anchor the final digest externally.
    """

    if not isinstance(events, (tuple, list)):
        raise ApprovalValidationError("invalid_audit_log")
    previous = None
    proposal_id = None
    identity_digest = None
    last_timestamp = 0
    for index, event in enumerate(events):
        if not isinstance(event, AuditEvent):
            raise ApprovalValidationError("invalid_audit_event")
        if event.sequence != index:
            raise ApprovalValidationError("invalid_audit_sequence")
        if not _is_digest(event.event_digest) or not hmac.compare_digest(
            event.event_digest, compute_audit_event_digest(event)
        ):
            raise ApprovalValidationError("invalid_audit_digest")
        expected_previous = None if previous is None else previous.event_digest
        if event.previous_event_digest != expected_previous:
            raise ApprovalValidationError("broken_audit_chain")
        if not isinstance(event.occurred_at, int) or isinstance(
            event.occurred_at, bool
        ):
            raise ApprovalValidationError("invalid_audit_timestamp")
        if event.occurred_at < last_timestamp:
            raise ApprovalValidationError("invalid_audit_timestamp")
        last_timestamp = event.occurred_at
        _validate_proposal_or_raise(event.proposal)
        _validate_owner(event.owner, "invalid_audit_owner")
        if event.owner.repository_id != event.proposal.identity.repository_id:
            raise ApprovalValidationError("invalid_audit_owner")
        if event.actor is not None:
            _validate_owner(event.actor, "invalid_audit_actor")
        if proposal_id is None:
            proposal_id = event.proposal_id
            identity_digest = event.identity_digest
        elif (
            event.proposal_id != proposal_id
            or event.identity_digest != identity_digest
        ):
            raise ApprovalValidationError("audit_binding_mismatch")
        _verify_audit_transition(event, previous)
        previous = event
    return True


__all__ = [
    "APPROVAL_VERSION",
    "ApprovalAction",
    "ApprovalRecord",
    "ApprovalStatus",
    "ApprovalValidationError",
    "AuditEvent",
    "OwnerPrincipal",
    "approve",
    "canonical_audit_event",
    "compute_audit_event_digest",
    "consume",
    "create_approval",
    "expire",
    "reject",
    "validate_owner",
    "verify_audit_chain",
    "verify_owner_binding",
]