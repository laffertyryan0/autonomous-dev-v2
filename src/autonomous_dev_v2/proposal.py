"""Immutable proposal identity for the V2 control plane (P2).

This module is a pure, offline identity component. It binds a requested action
to an exact repository, target revision, policy and (when applicable)
experiment scope. It produces canonical deterministic serializations and
digests and validates explicit creation/expiry fields.

It does not call GitHub, merge, persist state, verify an owner, or grant
authority. A matching identity is only a prerequisite for a future trusted
approval state machine; it is never owner approval. Replaying or re-scoping an
identity must be rejected by the caller's trusted adapter.
"""

from dataclasses import dataclass
from enum import Enum
import hashlib
import hmac
import json
import re
from typing import Optional

from .policy import compute_change_digest


PROPOSAL_VERSION = "v2-p2-1"

_MAX_INT64 = 2 ** 63 - 1


class ActionType(str, Enum):
    MERGE = "merge"
    EXPERIMENT = "experiment"


@dataclass(frozen=True)
class ProposalIdentity:
    """Exact scope of one requested action.

    repository_id is the forge's immutable numeric repository identifier, not
    a mutable owner/name string. target_branch is a short branch name such as
    ``main``. maximum_amount is an integer count of the currency's minor units;
    floating-point amounts are deliberately rejected.
    """

    repository_id: int
    target_branch: str
    base_sha: str
    pull_request_number: int
    head_sha: str
    change_digest: str
    policy_version: str
    action_type: ActionType
    experiment_manifest_digest: Optional[str] = None
    provider: Optional[str] = None
    maximum_amount: Optional[int] = None
    currency: Optional[str] = None


@dataclass(frozen=True)
class Proposal:
    """One immutable proposal instance with explicit UTC Unix-second bounds."""

    identity: ProposalIdentity
    created_at: int
    expires_at: int

    @property
    def identity_digest(self):
        return compute_identity_digest(self.identity)

    @property
    def proposal_id(self):
        return compute_proposal_id(self)


class ProposalValidationError(ValueError):
    """Fail-closed rejection carrying a stable reason code."""

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


_SHA_RE = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
_DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")
_TOKEN_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_CURRENCY_RE = re.compile(r"^[A-Z]{3}$")
_BRANCH_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,254}$")


def _require_int(value, reason, minimum, maximum):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ProposalValidationError(reason)


def _validate_branch(value):
    if not isinstance(value, str) or not _BRANCH_RE.fullmatch(value):
        raise ProposalValidationError("invalid_target_branch")
    if value.startswith("refs/") or value.endswith(("/", ".")):
        raise ProposalValidationError("invalid_target_branch")
    if "//" in value or ".." in value:
        raise ProposalValidationError("invalid_target_branch")
    for segment in value.split("/"):
        if not segment or segment.startswith(".") or segment.endswith(".lock"):
            raise ProposalValidationError("invalid_target_branch")


def _validate_sha(value, reason):
    if not isinstance(value, str) or not _SHA_RE.fullmatch(value):
        raise ProposalValidationError(reason)


def _validate_digest(value, reason):
    if not isinstance(value, str) or not _DIGEST_RE.fullmatch(value):
        raise ProposalValidationError(reason)


def _validate_identity(identity):
    if not isinstance(identity, ProposalIdentity):
        raise ProposalValidationError("invalid_identity")

    _require_int(
        identity.repository_id, "invalid_repository_id", 1, _MAX_INT64
    )
    _validate_branch(identity.target_branch)
    _validate_sha(identity.base_sha, "invalid_base_sha")
    _require_int(
        identity.pull_request_number,
        "invalid_pull_request_number",
        1,
        _MAX_INT64,
    )
    _validate_sha(identity.head_sha, "invalid_head_sha")
    _validate_digest(identity.change_digest, "invalid_change_digest")
    if not isinstance(identity.policy_version, str) or not _TOKEN_RE.fullmatch(
        identity.policy_version
    ):
        raise ProposalValidationError("invalid_policy_version")
    if not isinstance(identity.action_type, ActionType):
        raise ProposalValidationError("unknown_action_type")

    experiment_fields = (
        identity.experiment_manifest_digest,
        identity.provider,
        identity.maximum_amount,
        identity.currency,
    )
    if identity.action_type is ActionType.MERGE:
        if any(value is not None for value in experiment_fields):
            raise ProposalValidationError("unexpected_experiment_scope")
    else:  # ActionType.EXPERIMENT
        if any(value is None for value in experiment_fields):
            raise ProposalValidationError("incomplete_experiment_scope")
        _validate_digest(
            identity.experiment_manifest_digest,
            "invalid_experiment_manifest_digest",
        )
        if not isinstance(identity.provider, str) or not _TOKEN_RE.fullmatch(
            identity.provider
        ):
            raise ProposalValidationError("invalid_provider")
        _require_int(
            identity.maximum_amount,
            "invalid_maximum_amount",
            1,
            _MAX_INT64,
        )
        if not isinstance(identity.currency, str) or not _CURRENCY_RE.fullmatch(
            identity.currency
        ):
            raise ProposalValidationError("invalid_currency")

    return {
        "action_type": identity.action_type.value,
        "base_sha": identity.base_sha,
        "change_digest": identity.change_digest,
        "currency": identity.currency,
        "experiment_manifest_digest": identity.experiment_manifest_digest,
        "head_sha": identity.head_sha,
        "maximum_amount": identity.maximum_amount,
        "policy_version": identity.policy_version,
        "provider": identity.provider,
        "pull_request_number": identity.pull_request_number,
        "repository_id": identity.repository_id,
        "target_branch": identity.target_branch,
    }


def _validate_timestamp(value, reason):
    _require_int(value, reason, 0, _MAX_INT64)


def _canonical_json(value):
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    )


def _digest_text(value):
    return hashlib.sha256(value.encode("ascii")).hexdigest()


def validate_identity(identity):
    """Validate an identity and return its canonical field mapping.

    Raises ProposalValidationError with a stable reason code. Unknown action
    types, partial experiment scope, ambiguous values and wrong types fail
    closed.
    """

    return _validate_identity(identity)


def canonical_identity(identity):
    """Return the canonical deterministic JSON serialization of an identity."""

    normalized = _validate_identity(identity)
    return _canonical_json(
        {"identity": normalized, "version": PROPOSAL_VERSION}
    )


def compute_identity_digest(identity):
    """Return the SHA-256 digest of the canonical identity serialization."""

    return _digest_text(canonical_identity(identity))


def validate_proposal(proposal, now=None):
    """Validate proposal structure and optional current UTC Unix seconds.

    ``now`` is checked with exact integer comparisons: a proposal is not valid
    before ``created_at`` and is expired at ``expires_at``. Returns the
    normalized identity mapping.
    """

    if not isinstance(proposal, Proposal):
        raise ProposalValidationError("invalid_proposal")
    normalized = _validate_identity(proposal.identity)
    _validate_timestamp(proposal.created_at, "invalid_created_at")
    _validate_timestamp(proposal.expires_at, "invalid_expires_at")
    if proposal.expires_at <= proposal.created_at:
        raise ProposalValidationError("invalid_expiry")
    if now is not None:
        _validate_timestamp(now, "invalid_now")
        if now < proposal.created_at:
            raise ProposalValidationError("not_yet_valid")
        if now >= proposal.expires_at:
            raise ProposalValidationError("expired")
    return normalized


def canonical_proposal(proposal):
    """Return canonical JSON binding identity and creation/expiry fields."""

    normalized = validate_proposal(proposal)
    return _canonical_json(
        {
            "created_at": proposal.created_at,
            "expires_at": proposal.expires_at,
            "identity": normalized,
            "version": PROPOSAL_VERSION,
        }
    )


def compute_proposal_id(proposal):
    """Return the SHA-256 digest of the canonical proposal serialization.

    The identity digest identifies the bound action; the proposal ID also
    commits to the explicit validity window. A registry must still reject
    reuse of one identity under a different proposal window.
    """

    return _digest_text(canonical_proposal(proposal))


def build_identity(
    *,
    repository_id,
    target_branch,
    base_sha,
    pull_request_number,
    head_sha,
    policy_version,
    action_type,
    changes=None,
    change_digest=None,
    experiment_manifest_digest=None,
    provider=None,
    maximum_amount=None,
    currency=None
):
    """Build a validated identity from trusted fields.

    Exactly one of ``changes`` (normalized with the P1 digest rules) or an
    already computed ``change_digest`` must be supplied. Supplying both or
    neither is rejected as ambiguous.
    """

    if (changes is None) == (change_digest is None):
        raise ProposalValidationError("ambiguous_change_digest")
    if changes is not None:
        if isinstance(changes, tuple) and not changes:
            raise ProposalValidationError("empty_changes")
        try:
            change_digest = compute_change_digest(changes)
        except ValueError as exc:
            reason = getattr(exc, "reason", "invalid_changes")
            raise ProposalValidationError(reason) from exc
    identity = ProposalIdentity(
        repository_id=repository_id,
        target_branch=target_branch,
        base_sha=base_sha,
        pull_request_number=pull_request_number,
        head_sha=head_sha,
        change_digest=change_digest,
        policy_version=policy_version,
        action_type=action_type,
        experiment_manifest_digest=experiment_manifest_digest,
        provider=provider,
        maximum_amount=maximum_amount,
        currency=currency,
    )
    _validate_identity(identity)
    return identity


def build_proposal(identity, created_at, expires_at, now=None):
    """Build and validate one proposal instance."""

    proposal = Proposal(
        identity=identity, created_at=created_at, expires_at=expires_at
    )
    validate_proposal(proposal, now=now)
    return proposal


def verify_identity_binding(identity, expected_identity):
    """Require ``identity`` to equal a trusted expected identity exactly.

    Returns True on an exact match. Any difference, including a different
    repository, PR, SHA, action, policy or experiment scope, raises
    ``identity_mismatch``. A match is not an authorization decision.
    """

    if not isinstance(expected_identity, ProposalIdentity):
        raise ProposalValidationError("invalid_expected_identity")
    actual_digest = compute_identity_digest(identity)
    expected_digest = compute_identity_digest(expected_identity)
    if not hmac.compare_digest(actual_digest, expected_digest):
        raise ProposalValidationError("identity_mismatch")
    return True


def verify_proposal_binding(proposal, expected_identity, now=None):
    """Validate a proposal and its exact identity binding."""

    validate_proposal(proposal, now=now)
    return verify_identity_binding(proposal.identity, expected_identity)


__all__ = [
    "PROPOSAL_VERSION",
    "ActionType",
    "Proposal",
    "ProposalIdentity",
    "ProposalValidationError",
    "build_identity",
    "build_proposal",
    "canonical_identity",
    "canonical_proposal",
    "compute_identity_digest",
    "compute_proposal_id",
    "validate_identity",
    "validate_proposal",
    "verify_identity_binding",
    "verify_proposal_binding",
]