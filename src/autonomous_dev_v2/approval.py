"""Immutable approval and audit state machine for the V2 control plane (P2).

This module is a pure, offline state machine. It binds one owner principal to
one exact proposal and records every transition in an append-only hash-chained
audit trail. It does not call GitHub, verify a real user, persist state, merge,
or grant authority. Approval is a prerequisite for a future trusted merge
controller; it is never merge authority itself.

States: pending, approved, rejected, expired, consumed. Transitions are
immutable: each returns a new record and requires the caller's expected
revision, so a trusted store can reject concurrent conflicting decisions with
compare-and-swap. Every transition re-validates the proposal, its exact
identity binding and (where applicable) the acting owner principal.
"""

from dataclasses import dataclass
from enum import Enum
import hashlib
import hmac
import json
from typing import Optional, Tuple

from .proposal import (
    Proposal,
    ProposalIdentity,
    ProposalValidationError,
    compute_identity_digest,
    compute_proposal_id,
    validate_proposal,
    verify_identity_binding,
    verify_proposal_binding,
)


APPROVAL_VERSION = "v2-p2-approval-1"

_MAX_INT64 = 2 ** 63 - 1
_ZERO_DIGEST = "0" * 64
_DIGEST_CHARS = frozenset("0123456789abcdef")


class ApprovalStatus(str, Enum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    EXPIRED = "expired"
    CONSUMED = "consumed"


class ApprovalAction(str, Enum):
    REQUEST = "request"
    APPROVE = "approve"
    REJECT = "reject"
    EXPIRE = "expire"
    CONSUME = "consume"


@dataclass(frozen=True)
class OwnerPrincipal:
    """Verified owner identity bound to one repository.

    ``verified`` is a typed trust boundary, like P1 verification evidence. Only
    a future trusted identity adapter may set it after authenticating an
    immutable numeric owner ID; this module cannot prove a real-world identity.
    """

    owner_id: int
    repository_id: int
    verified: bool


@dataclass(frozen=True)
class AuditEvent:
    """One append-only transition in an approval's hash chain."""

    sequence: int
    action: str
    from_status: Optional[str]
    to_status: str
    actor_id: Optional[int]
    occurred_at: int
    approval_id: str
    proposal_id: str
    identity_digest: str
    previous_digest: str
    event_digest: str


@dataclass(frozen=True)
class ApprovalRecord:
    """Immutable approval state; transitions return new instances."""

    approval_id: str
    proposal: Proposal
    owner: OwnerPrincipal
    status: ApprovalStatus
    revision: int
    events: Tuple[AuditEvent, ...]


class ApprovalValidationError(ValueError):
    """Fail-closed rejection carrying a stable reason code."""

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def _require_int(value, reason, minimum, maximum):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ApprovalValidationError(reason)


def _canonical_json(value):
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    )


def _digest_text(value):
    return hashlib.sha256(value.encode("ascii")).hexdigest()


def _is_digest(value):
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(char in _DIGEST_CHARS for char in value)
    )


def _validate_principal(principal):
    if not isinstance(principal, OwnerPrincipal):
        raise ApprovalValidationError("invalid_principal")
    _require_int(principal.owner_id, "invalid_principal", 1, _MAX_INT64)
    _require_int(principal.repository_id, "invalid_principal", 1, _MAX_INT64)
    if type(principal.verified) is not bool:
        raise ApprovalValidationError("invalid_principal")
    if not principal.verified:
        raise ApprovalValidationError("unverified_principal")


def _validate_now(now):
    _require_int(now, "invalid_now", 0, _MAX_INT64)


def _wrap_proposal_error(exc):
    if isinstance(exc, ProposalValidationError):
        return ApprovalValidationError(exc.reason)
    return ApprovalValidationError("invalid_proposal")


def compute_approval_id(proposal, owner):
    """Return the deterministic ID binding one proposal to one owner."""

    if not isinstance(proposal, Proposal):
        raise ApprovalValidationError("invalid_proposal")
    _validate_principal(owner)
    try:
        proposal_id = compute_proposal_id(proposal)
    except ProposalValidationError as exc:
        raise _wrap_proposal_error(exc) from exc
    return _digest_text(
        _canonical_json(
            {
                "approval": {
                    "owner_id": owner.owner_id,
                    "proposal_id": proposal_id,
                    "repository_id": owner.repository_id,
                },
                "version": APPROVAL_VERSION,
            }
        )
    )


def _event_fields(
    *,
    sequence,
    action,
    from_status,
    to_status,
    actor_id,
    occurred_at,
    approval_id,
    proposal_id,
    identity_digest,
    previous_digest
):
    return {
        "action": action,
        "actor_id": actor_id,
        "approval_id": approval_id,
        "from_status": from_status,
        "identity_digest": identity_digest,
        "occurred_at": occurred_at,
        "previous_digest": previous_digest,
        "proposal_id": proposal_id,
        "sequence": sequence,
        "to_status": to_status,
    }


def _compute_event_digest(fields):
    return _digest_text(
        _canonical_json({"event": fields, "version": APPROVAL_VERSION})
    )


def _make_event(**fields):
    return AuditEvent(
        **fields, event_digest=_compute_event_digest(fields)
    )


def _valid_transition(action, from_status, to_status):
    if action == ApprovalAction.APPROVE.value:
        return (
            from_status == ApprovalStatus.PENDING.value
            and to_status == ApprovalStatus.APPROVED.value
        )
    if action == ApprovalAction.REJECT.value:
        return (
            from_status == ApprovalStatus.PENDING.value
            and to_status == ApprovalStatus.REJECTED.value
        )
    if action == ApprovalAction.EXPIRE.value:
        return (
            from_status
            in (
                ApprovalStatus.PENDING.value,
                ApprovalStatus.APPROVED.value,
            )
            and to_status == ApprovalStatus.EXPIRED.value
        )
    if action == ApprovalAction.CONSUME.value:
        return (
            from_status == ApprovalStatus.APPROVED.value
            and to_status == ApprovalStatus.CONSUMED.value
        )
    return False


def request_approval(proposal, owner, now):
    """Create a pending approval bound to an exact proposal and owner."""

    _validate_now(now)
    try:
        validate_proposal(proposal, now=now)
    except ProposalValidationError as exc:
        raise _wrap_proposal_error(exc) from exc
    _validate_principal(owner)
    if owner.repository_id != proposal.identity.repository_id:
        raise ApprovalValidationError("principal_repository_mismatch")

    approval_id = compute_approval_id(proposal, owner)
    proposal_id = compute_proposal_id(proposal)
    identity_digest = compute_identity_digest(proposal.identity)
    event = _make_event(
        **_event_fields(
            sequence=0,
            action=ApprovalAction.REQUEST.value,
            from_status=None,
            to_status=ApprovalStatus.PENDING.value,
            actor_id=owner.owner_id,
            occurred_at=now,
            approval_id=approval_id,
            proposal_id=proposal_id,
            identity_digest=identity_digest,
            previous_digest=_ZERO_DIGEST,
        )
    )
    return ApprovalRecord(
        approval_id=approval_id,
        proposal=proposal,
        owner=owner,
        status=ApprovalStatus.PENDING,
        revision=0,
        events=(event,),
    )


def _event_fields_from_event(event):
    return _event_fields(
        sequence=event.sequence,
        action=event.action,
        from_status=event.from_status,
        to_status=event.to_status,
        actor_id=event.actor_id,
        occurred_at=event.occurred_at,
        approval_id=event.approval_id,
        proposal_id=event.proposal_id,
        identity_digest=event.identity_digest,
        previous_digest=event.previous_digest,
    )


def verify_audit_trail(record):
    """Verify append-only audit integrity and return True.

    Checks the hash chain, event sequence, exact proposal/owner scope, legal
    state transitions, actor binding and timestamp order. Any mismatch raises
    ``audit_mismatch``; malformed records fail closed.
    """

    if not isinstance(record, ApprovalRecord):
        raise ApprovalValidationError("invalid_record")
    if not isinstance(record.status, ApprovalStatus):
        raise ApprovalValidationError("invalid_status")
    _require_int(record.revision, "invalid_revision", 0, _MAX_INT64)
    if not isinstance(record.events, tuple) or not record.events:
        raise ApprovalValidationError("invalid_audit")

    try:
        expected_approval_id = compute_approval_id(
            record.proposal, record.owner
        )
    except ApprovalValidationError:
        raise
    if not _is_digest(record.approval_id) or not hmac.compare_digest(
        record.approval_id, expected_approval_id
    ):
        raise ApprovalValidationError("audit_mismatch")

    try:
        validate_proposal(record.proposal)
        proposal_id = compute_proposal_id(record.proposal)
        identity_digest = compute_identity_digest(record.proposal.identity)
    except ProposalValidationError as exc:
        raise _wrap_proposal_error(exc) from exc

    previous_digest = _ZERO_DIGEST
    previous_status = None
    previous_time = None
    valid_actions = {action.value for action in ApprovalAction}
    valid_statuses = {status.value for status in ApprovalStatus}

    for index, event in enumerate(record.events):
        if not isinstance(event, AuditEvent):
            raise ApprovalValidationError("audit_mismatch")
        if type(event.sequence) is not int or event.sequence != index:
            raise ApprovalValidationError("audit_mismatch")
        if (
            type(event.action) is not str
            or event.action not in valid_actions
        ):
            raise ApprovalValidationError("audit_mismatch")
        if (
            type(event.to_status) is not str
            or event.to_status not in valid_statuses
        ):
            raise ApprovalValidationError("audit_mismatch")
        if event.from_status is not None and (
            type(event.from_status) is not str
            or event.from_status not in valid_statuses
        ):
            raise ApprovalValidationError("audit_mismatch")
        if event.from_status != previous_status:
            raise ApprovalValidationError("audit_mismatch")
        if not _is_digest(event.previous_digest) or not hmac.compare_digest(
            event.previous_digest, previous_digest
        ):
            raise ApprovalValidationError("audit_mismatch")
        if not _is_digest(event.approval_id) or not hmac.compare_digest(
            event.approval_id, record.approval_id
        ):
            raise ApprovalValidationError("audit_mismatch")
        if not _is_digest(event.proposal_id) or not hmac.compare_digest(
            event.proposal_id, proposal_id
        ):
            raise ApprovalValidationError("audit_mismatch")
        if not _is_digest(event.identity_digest) or not hmac.compare_digest(
            event.identity_digest, identity_digest
        ):
            raise ApprovalValidationError("audit_mismatch")
        if event.actor_id is not None:
            _require_int(
                event.actor_id, "audit_mismatch", 1, _MAX_INT64
            )
        if event.action == ApprovalAction.EXPIRE.value:
            if event.actor_id is not None:
                raise ApprovalValidationError("audit_mismatch")
        elif event.actor_id != record.owner.owner_id:
            raise ApprovalValidationError("audit_mismatch")
        _require_int(event.occurred_at, "audit_mismatch", 0, _MAX_INT64)
        if previous_time is not None and event.occurred_at < previous_time:
            raise ApprovalValidationError("audit_mismatch")

        if index == 0:
            if (
                event.action != ApprovalAction.REQUEST.value
                or event.from_status is not None
                or event.to_status != ApprovalStatus.PENDING.value
            ):
                raise ApprovalValidationError("audit_mismatch")
        elif event.action == ApprovalAction.REQUEST.value or not (
            _valid_transition(
                event.action, event.from_status, event.to_status
            )
        ):
            raise ApprovalValidationError("audit_mismatch")

        expected_digest = _compute_event_digest(
            _event_fields_from_event(event)
        )
        if not _is_digest(event.event_digest) or not hmac.compare_digest(
            event.event_digest, expected_digest
        ):
            raise ApprovalValidationError("audit_mismatch")

        previous_digest = event.event_digest
        previous_status = event.to_status
        previous_time = event.occurred_at

    if record.revision != len(record.events) - 1:
        raise ApprovalValidationError("audit_mismatch")
    if record.status.value != previous_status:
        raise ApprovalValidationError("audit_mismatch")
    return True


def _prepare_transition(
    record,
    proposal,
    expected_identity,
    now,
    expected_revision,
    *,
    check_expiry
):
    verify_audit_trail(record)
    _require_int(expected_revision, "invalid_revision", 0, _MAX_INT64)
    if expected_revision != record.revision:
        raise ApprovalValidationError("stale_revision")
    if not isinstance(proposal, Proposal):
        raise ApprovalValidationError("invalid_proposal")
    try:
        supplied_proposal_id = compute_proposal_id(proposal)
        stored_proposal_id = compute_proposal_id(record.proposal)
    except ProposalValidationError as exc:
        raise _wrap_proposal_error(exc) from exc
    if not hmac.compare_digest(supplied_proposal_id, stored_proposal_id):
        raise ApprovalValidationError("proposal_mismatch")

    try:
        if check_expiry:
            verify_proposal_binding(
                proposal, expected_identity, now=now
            )
        else:
            validate_proposal(proposal)
            if not isinstance(expected_identity, ProposalIdentity):
                raise ProposalValidationError("invalid_expected_identity")
            verify_identity_binding(
                proposal.identity, expected_identity
            )
    except ProposalValidationError as exc:
        raise _wrap_proposal_error(exc) from exc


def _require_pending(record):
    if record.status is ApprovalStatus.PENDING:
        return
    reasons = {
        ApprovalStatus.APPROVED: "already_approved",
        ApprovalStatus.REJECTED: "already_rejected",
        ApprovalStatus.EXPIRED: "already_expired",
        ApprovalStatus.CONSUMED: "already_consumed",
    }
    raise ApprovalValidationError(
        reasons.get(record.status, "invalid_transition")
    )


def _require_actor(record, actor):
    _validate_principal(actor)
    if actor.repository_id != record.owner.repository_id:
        raise ApprovalValidationError("actor_repository_mismatch")
    if actor.owner_id != record.owner.owner_id:
        raise ApprovalValidationError("wrong_actor")
    return actor.owner_id


def _advance(record, action, to_status, actor_id, now):
    event = _make_event(
        **_event_fields(
            sequence=record.revision + 1,
            action=action.value,
            from_status=record.status.value,
            to_status=to_status.value,
            actor_id=actor_id,
            occurred_at=now,
            approval_id=record.approval_id,
            proposal_id=compute_proposal_id(record.proposal),
            identity_digest=compute_identity_digest(
                record.proposal.identity
            ),
            previous_digest=record.events[-1].event_digest,
        )
    )
    return ApprovalRecord(
        approval_id=record.approval_id,
        proposal=record.proposal,
        owner=record.owner,
        status=to_status,
        revision=record.revision + 1,
        events=record.events + (event,),
    )


def approve(
    record,
    proposal,
    actor,
    expected_identity,
    now,
    expected_revision
):
    """Approve a pending record; only the bound verified owner may act."""

    _prepare_transition(
        record,
        proposal,
        expected_identity,
        now,
        expected_revision,
        check_expiry=True,
    )
    _require_pending(record)
    actor_id = _require_actor(record, actor)
    return _advance(
        record,
        ApprovalAction.APPROVE,
        ApprovalStatus.APPROVED,
        actor_id,
        now,
    )


def reject(
    record,
    proposal,
    actor,
    expected_identity,
    now,
    expected_revision
):
    """Reject a pending record; only the bound verified owner may act."""

    _prepare_transition(
        record,
        proposal,
        expected_identity,
        now,
        expected_revision,
        check_expiry=True,
    )
    _require_pending(record)
    actor_id = _require_actor(record, actor)
    return _advance(
        record,
        ApprovalAction.REJECT,
        ApprovalStatus.REJECTED,
        actor_id,
        now,
    )


def expire(record, proposal, expected_identity, now, expected_revision):
    """Expire a pending or approved record once the proposal has expired.

    Expiration is a system transition and deliberately has no actor. It still
    requires exact proposal/identity binding and the expected revision.
    """

    _validate_now(now)
    _prepare_transition(
        record,
        proposal,
        expected_identity,
        now,
        expected_revision,
        check_expiry=False,
    )
    if record.status is ApprovalStatus.EXPIRED:
        raise ApprovalValidationError("already_expired")
    if record.status not in (
        ApprovalStatus.PENDING,
        ApprovalStatus.APPROVED,
    ):
        raise ApprovalValidationError("invalid_transition")
    if now < record.proposal.expires_at:
        raise ApprovalValidationError("not_expired")
    return _advance(
        record,
        ApprovalAction.EXPIRE,
        ApprovalStatus.EXPIRED,
        None,
        now,
    )


def consume(
    record,
    proposal,
    actor,
    expected_identity,
    now,
    expected_revision
):
    """Consume an approved record exactly once for a future trusted action."""

    _prepare_transition(
        record,
        proposal,
        expected_identity,
        now,
        expected_revision,
        check_expiry=True,
    )
    if record.status is ApprovalStatus.CONSUMED:
        raise ApprovalValidationError("already_consumed")
    if record.status is not ApprovalStatus.APPROVED:
        raise ApprovalValidationError("invalid_transition")
    actor_id = _require_actor(record, actor)
    return _advance(
        record,
        ApprovalAction.CONSUME,
        ApprovalStatus.CONSUMED,
        actor_id,
        now,
    )


def verify_approval_binding(record, expected_identity, now=None):
    """Verify audit integrity and exact identity/validity binding."""

    verify_audit_trail(record)
    try:
        validate_proposal(record.proposal, now=now)
        verify_identity_binding(
            record.proposal.identity, expected_identity
        )
    except ProposalValidationError as exc:
        raise _wrap_proposal_error(exc) from exc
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
    "compute_approval_id",
    "consume",
    "expire",
    "reject",
    "request_approval",
    "verify_approval_binding",
    "verify_audit_trail",
]