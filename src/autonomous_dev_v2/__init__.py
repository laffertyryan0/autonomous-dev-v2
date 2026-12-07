"""V2 successor package; offline components are implemented incrementally.

The supervised V1 control plane does not import or execute this package.
The P1 policy module is an offline evaluator, not merge authority.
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

__all__ = [
    "POLICY_VERSION",
    "Candidate",
    "Change",
    "Decision",
    "OperatingMode",
    "Policy",
    "RiskResult",
    "VerificationEvidence",
    "classify",
    "compute_change_digest",
]