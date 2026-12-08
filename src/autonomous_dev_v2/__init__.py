"""V2 successor package; offline components are implemented incrementally.

The supervised V1 control plane does not import or execute this package.
The P1 policy module is an offline evaluator, not merge authority.
The P2 proposal module defines immutable identity, not owner approval.
"""

from .policy import (
    POLICY_VERSION,
    Candidate,
    Change,
    Decision,
    OperatingMode,
    Policy,
    RiskResult,
    VerificationEvidence,
    classify,
    compute_change_digest,
)
from .proposal import (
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

__all__ = [
    "POLICY_VERSION",
    "PROPOSAL_VERSION",
    "ActionType",
    "Candidate",
    "Change",
    "Decision",
    "OperatingMode",
    "Policy",
    "Proposal",
    "ProposalIdentity",
    "ProposalValidationError",
    "RiskResult",
    "VerificationEvidence",
    "build_identity",
    "build_proposal",
    "canonical_identity",
    "canonical_proposal",
    "classify",
    "compute_change_digest",
    "compute_identity_digest",
    "compute_proposal_id",
    "validate_identity",
    "validate_proposal",
    "verify_identity_binding",
    "verify_proposal_binding",
]