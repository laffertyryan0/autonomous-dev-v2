"""Deterministic, offline risk classification for the V2 control plane.

This module is a pure policy evaluator. It does not call GitHub, read files,
merge, or grant authority. Callers must supply a trusted policy snapshot,
normalized candidate metadata, and evidence obtained from a trusted verifier.
Untrusted author claims and pull-request text are deliberately ignored.

Decisions:
- hold: malformed, stale, ambiguous, paused, or unverified input; no action.
- approval_required: valid changes that need owner review.
- eligible_for_auto_merge: a recommendation only, never merge authority.

All unknown modes, statuses, policy versions, and malformed metadata fail
closed. Sensitive paths always require approval even if an allowlist matches.
"""

from dataclasses import dataclass
from enum import Enum
import hashlib
import json
import re
import unicodedata
from typing import Optional, Tuple


POLICY_VERSION = "v2-p1-1"


class OperatingMode(str, Enum):
    SUPERVISED = "supervised"
    SEMI_AUTONOMOUS = "semi-autonomous"
    AUTONOMOUS = "autonomous"
    PAUSED = "paused"


class Decision(str, Enum):
    HOLD = "hold"
    APPROVAL_REQUIRED = "approval_required"
    ELIGIBLE_FOR_AUTO_MERGE = "eligible_for_auto_merge"


@dataclass(frozen=True)
class Change:
    """Trusted normalized metadata for one changed file.

    Paths are repository-relative. Renames must set both old_path and new_path.
    """

    status: str
    old_path: Optional[str] = None
    new_path: Optional[str] = None
    additions: int = 0
    deletions: int = 0
    size_bytes: int = 0
    binary: bool = False
    old_mode: Optional[str] = None
    new_mode: Optional[str] = None
    kind: str = "file"

    @classmethod
    def added(cls, path, **kwargs):
        return cls(status="added", new_path=path, **kwargs)

    @classmethod
    def modified(cls, path, **kwargs):
        return cls(status="modified", old_path=path, new_path=path, **kwargs)

    @classmethod
    def removed(cls, path, **kwargs):
        return cls(status="removed", old_path=path, **kwargs)

    @classmethod
    def renamed(cls, old_path, new_path, **kwargs):
        return cls(status="renamed", old_path=old_path, new_path=new_path, **kwargs)


@dataclass(frozen=True)
class Candidate:
    """Candidate revision and changed files.

    claims is untrusted metadata (author assertions, labels, agent summaries).
    It is intentionally excluded from validation, digests, and decisions.
    """

    base_sha: str
    head_sha: str
    changes: Tuple[Change, ...]
    claims: Tuple[Tuple[str, str], ...] = ()


@dataclass(frozen=True)
class Policy:
    """Owner-controlled policy snapshot; never load this from candidate text."""

    version: str = POLICY_VERSION
    trusted: bool = True
    allowed_paths: Tuple[str, ...] = ()
    allowed_path_prefixes: Tuple[str, ...] = ()
    max_files: int = 20
    max_file_bytes: int = 32 * 1024
    max_total_bytes: int = 128 * 1024
    max_additions: int = 500
    max_deletions: int = 500


@dataclass(frozen=True)
class VerificationEvidence:
    """Evidence from an independent trusted verifier bound to one revision."""

    head_sha: str
    base_sha: str
    policy_version: str
    change_digest: str
    trusted: bool
    verified: bool


@dataclass(frozen=True)
class RiskResult:
    decision: Decision
    reasons: Tuple[str, ...]

    @property
    def eligible(self):
        return self.decision is Decision.ELIGIBLE_FOR_AUTO_MERGE


class _InvalidInput(ValueError):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


_REVISION_RE = re.compile(r"^[0-9A-Za-z][0-9A-Za-z._-]{0,127}$")
_MODE_RE = re.compile(r"^[0-7]{6}$")
_WINDOWS_RESERVED = {
    "con", "prn", "aux", "nul",
    "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8", "com9",
    "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
}

# Path categories are intentionally conservative. A false positive costs an
# owner review; a false negative could automate a security-sensitive change.
_CONTROL_PREFIXES = (".github", "automation", "docs/workflow-proposals")
_CONTROL_EXACT = {
    "agents.md", ".gitignore", ".gitattributes", ".gitmodules",
    "project/check.sh",
}
_PROJECT_POLICY_EXACT = {
    "project/mission.md", "project/roadmap.md", "project/decisions.md",
}
_SECURITY_EXACT = {"security.md", "docs/security.md", "docs/security/policy.md"}
_AUTH_BUDGET_SEGMENTS = {
    "policy", "policies", "gateway", "gateways", "auth", "authentication",
    "authorization", "oauth", "oauth2", "iam", "rbac", "budget", "budgets",
    "billing", "merge", "merges", "scheduler", "scheduling", "approval",
    "approvals",
}
_TEST_SEGMENTS = {"test", "tests", "testing", "__tests__", "spec", "specs"}
_DEPLOY_SEGMENTS = {
    "deploy", "deployment", "deployments", "infra", "infrastructure",
    "terraform", "k8s", "kubernetes", "helm", "ansible", "cloudformation",
}
_CREDENTIAL_SEGMENTS = {
    ".ssh", ".aws", ".azure", ".gcloud", ".kube", "secrets", "credentials",
    "config", "configs", "settings",
}
_DEPENDENCY_FILES = {
    "package.json", "package-lock.json", "npm-shrinkwrap.json", "yarn.lock",
    "pnpm-lock.yaml", "pyproject.toml", "poetry.lock", "uv.lock", "pdm.lock",
    "pipfile", "pipfile.lock", "setup.py", "setup.cfg", "cargo.toml",
    "cargo.lock", "go.mod", "go.sum", "gemfile", "gemfile.lock",
    "composer.json", "composer.lock", "pom.xml", "build.gradle",
    "build.gradle.kts", "settings.gradle", "gradle.properties", "mix.exs",
    "mix.lock", "pubspec.yaml", "package.swift", "package.resolved",
    "packages.lock.json", "paket.dependencies", "environment.yml",
    "environment.yaml", "conda-lock.yml", "tox.ini", "noxfile.py",
    "pytest.ini", ".pre-commit-config.yaml", "makefile", "gnumakefile",
    "justfile", "taskfile.yml", "cmakelists.txt", "meson.build",
    "build.ninja", "workspace", "build.bazel",
}
_DEPLOY_FILES = {
    "dockerfile", "containerfile", "docker-compose.yml", "vagrantfile",
    "jenkinsfile", "serverless.yml", "app.yaml", "fly.toml", "procfile",
}
_CI_FILES = {
    ".gitlab-ci.yml", ".travis.yml", "azure-pipelines.yml", "appveyor.yml",
    "cloudbuild.yaml", "buildkite.yml",
}
_CREDENTIAL_SUFFIXES = (
    ".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".kdbx", ".asc",
)


def _normalize_path(path):
    """Return a strict repository-relative path or raise _InvalidInput."""
    if not isinstance(path, str) or not path:
        raise _InvalidInput("invalid_path")
    if len(path) > 1024 or path != path.strip():
        raise _InvalidInput("invalid_path")
    if path != unicodedata.normalize("NFC", path):
        raise _InvalidInput("invalid_path")
    if "\\" in path or path.startswith(("/", "~")):
        raise _InvalidInput("invalid_path")
    if re.match(r"^[A-Za-z]:", path):
        raise _InvalidInput("invalid_path")
    for char in path:
        category = unicodedata.category(char)
        if category in ("Cc", "Cf", "Cs"):
            raise _InvalidInput("invalid_path")
    parts = path.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise _InvalidInput("invalid_path")
    for part in parts:
        if len(part) > 255 or part.endswith((".", " ")):
            raise _InvalidInput("invalid_path")
        if part.lower() == ".git":
            raise _InvalidInput("invalid_path")
        if ":" in part:
            raise _InvalidInput("invalid_path")
        stem = part.split(".", 1)[0].lower()
        if stem in _WINDOWS_RESERVED:
            raise _InvalidInput("invalid_path")
    return path


def _has_prefix(path, prefix):
    return path == prefix or path.startswith(prefix + "/")


def _is_allowlisted(path, allowed_paths, allowed_prefixes):
    return path in allowed_paths or any(
        _has_prefix(path, prefix) for prefix in allowed_prefixes
    )


def _is_unusual_path(path):
    if any(ord(char) > 126 or ord(char) < 32 for char in path):
        return True
    if any(char.isspace() for char in path):
        return True
    return any(part.startswith(".") for part in path.split("/"))


def _is_test_path(parts, name):
    if any(part in _TEST_SEGMENTS for part in parts[:-1]):
        return True
    if name in {
        "conftest.py", "tox.ini", "noxfile.py", "pytest.ini", "tests.py",
        "check.sh", "test.sh", "tests.sh", "run_tests.sh", "spec_helper.rb",
    }:
        return True
    if name.startswith(("test_", "test.", "tests.", "spec_")):
        return True
    if name.endswith(("_test.py", "_test.go", ".test.js", ".spec.js",
                      ".test.ts", ".spec.ts", ".test.tsx", ".spec.tsx",
                      "_spec.rb", ".spec.rb")):
        return True
    return False


def _is_dependency_file(name):
    if name in _DEPENDENCY_FILES:
        return True
    if name.startswith("requirements") and name.endswith((".txt", ".in")):
        return True
    if name == "requirements":
        return True
    if name.startswith("dockerfile.") or name.startswith("docker-compose."):
        return True
    return name.endswith((".lock", ".lockb"))


def _validate_policy(policy):
    if not isinstance(policy, Policy):
        raise _InvalidInput("invalid_policy")
    if not isinstance(policy.version, str) or not policy.version:
        raise _InvalidInput("invalid_policy")
    if policy.version != POLICY_VERSION:
        raise _InvalidInput("unknown_policy_version")
    if type(policy.trusted) is not bool:
        raise _InvalidInput("invalid_policy")
    if not policy.trusted:
        raise _InvalidInput("untrusted_policy")
    if not isinstance(policy.allowed_paths, tuple):
        raise _InvalidInput("invalid_policy")
    if not isinstance(policy.allowed_path_prefixes, tuple):
        raise _InvalidInput("invalid_policy")
    for field in ("max_files", "max_file_bytes", "max_total_bytes"):
        value = getattr(policy, field)
        if type(value) is not int or value < 1:
            raise _InvalidInput("invalid_policy")
    for field in ("max_additions", "max_deletions"):
        value = getattr(policy, field)
        if type(value) is not int or value < 0:
            raise _InvalidInput("invalid_policy")
    try:
        allowed_paths = frozenset(
            _normalize_path(path) for path in policy.allowed_paths
        )
        allowed_prefixes = tuple(
            _normalize_path(path) for path in policy.allowed_path_prefixes
        )
    except _InvalidInput:
        raise _InvalidInput("invalid_policy")
    return allowed_paths, allowed_prefixes


def _normalize_change(change):
    if not isinstance(change, Change):
        raise _InvalidInput("invalid_change")
    if not isinstance(change.status, str) or change.status not in {
        "added", "modified", "removed", "renamed",
    }:
        raise _InvalidInput("unknown_status")
    if type(change.binary) is not bool:
        raise _InvalidInput("invalid_change")
    if not isinstance(change.kind, str) or not change.kind:
        raise _InvalidInput("invalid_change")
    for field in ("additions", "deletions", "size_bytes"):
        value = getattr(change, field)
        if type(value) is not int or value < 0:
            raise _InvalidInput("invalid_change")
    for field in ("old_mode", "new_mode"):
        value = getattr(change, field)
        if value is not None and (
            not isinstance(value, str) or not _MODE_RE.match(value)
        ):
            raise _InvalidInput("invalid_change")

    status = change.status
    old_path = new_path = None
    if status == "added":
        if change.old_path is not None or change.new_path is None:
            raise _InvalidInput("invalid_change")
        if change.old_mode is not None:
            raise _InvalidInput("invalid_change")
        new_path = _normalize_path(change.new_path)
    elif status == "modified":
        if change.old_path is None or change.new_path is None:
            raise _InvalidInput("invalid_change")
        old_path = _normalize_path(change.old_path)
        new_path = _normalize_path(change.new_path)
        if old_path != new_path:
            raise _InvalidInput("invalid_change")
    elif status == "removed":
        if change.old_path is None or change.new_path is not None:
            raise _InvalidInput("invalid_change")
        if change.new_mode is not None:
            raise _InvalidInput("invalid_change")
        old_path = _normalize_path(change.old_path)
    else:  # renamed
        if change.old_path is None or change.new_path is None:
            raise _InvalidInput("invalid_change")
        old_path = _normalize_path(change.old_path)
        new_path = _normalize_path(change.new_path)
        if old_path == new_path:
            raise _InvalidInput("invalid_change")

    return {
        "status": status,
        "old_path": old_path,
        "new_path": new_path,
        "additions": change.additions,
        "deletions": change.deletions,
        "size_bytes": change.size_bytes,
        "binary": change.binary,
        "old_mode": change.old_mode,
        "new_mode": change.new_mode,
        "kind": change.kind.lower(),
    }


def _normalize_candidate_changes(changes):
    if not isinstance(changes, tuple):
        raise _InvalidInput("invalid_changes")
    normalized = []
    seen_paths = set()
    for change in changes:
        item = _normalize_change(change)
        item_paths = {
            path for path in (item["old_path"], item["new_path"])
            if path is not None
        }
        for path in item_paths:
            if path in seen_paths:
                raise _InvalidInput("duplicate_path")
            seen_paths.add(path)
        normalized.append(item)
    return normalized


def _digest_normalized(normalized):
    entries = [
        json.dumps(item, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        for item in normalized
    ]
    entries.sort()
    payload = json.dumps(entries, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(payload.encode("ascii")).hexdigest()


def compute_change_digest(changes):
    """Compute a deterministic digest over normalized changed-file metadata.

    The digest is order-independent and excludes untrusted claims. A caller
    must still validate the candidate before treating the digest as identity.
    """
    if not isinstance(changes, tuple):
        raise _InvalidInput("invalid_changes")
    return _digest_normalized(_normalize_candidate_changes(changes))


def _validate_revision(value, reason):
    if not isinstance(value, str) or not _REVISION_RE.match(value):
        raise _InvalidInput(reason)


def _mode_risk(item):
    reasons = set()
    old_mode = item["old_mode"]
    new_mode = item["new_mode"]
    if old_mode is not None and new_mode is not None and old_mode != new_mode:
        reasons.add("mode_change")
    if new_mode is not None:
        try:
            executable = bool(int(new_mode, 8) & 0o111)
        except ValueError:
            executable = True
        if executable and old_mode != new_mode:
            reasons.add("executable_mode")
    return reasons


def _sensitive_reasons(path):
    """Classify a normalized path; a match can never become auto-eligible."""
    lower = path.lower()
    parts = lower.split("/")
    name = parts[-1]
    stem = name.split(".", 1)[0]
    tokens = set(re.split(r"[^a-z0-9]+", stem))
    reasons = set()

    if any(_has_prefix(lower, prefix) for prefix in _CONTROL_PREFIXES):
        reasons.add("control_plane_path")
    if lower in _CONTROL_EXACT or lower in _PROJECT_POLICY_EXACT:
        reasons.add("control_plane_path")
    if lower in _SECURITY_EXACT or "security" in parts[:-1]:
        reasons.add("security_document")
    if "security" in tokens:
        reasons.add("security_document")
    if lower == "src/autonomous_dev_v2" or lower.startswith("src/autonomous_dev_v2/"):
        reasons.add("policy_code")
    if any(part in _AUTH_BUDGET_SEGMENTS for part in parts[:-1]):
        reasons.add("policy_code")
    if tokens & _AUTH_BUDGET_SEGMENTS:
        reasons.add("policy_code")
    if _is_test_path(parts, name):
        reasons.add("test_change")
    if _is_dependency_file(name):
        reasons.add("dependency_change")
    if any(part in _DEPLOY_SEGMENTS for part in parts[:-1]):
        reasons.add("deployment_path")
    if name in _DEPLOY_FILES or name in _CI_FILES:
        reasons.add("deployment_path")
    if name.endswith((".tf", ".tfvars", ".tfstate")):
        reasons.add("deployment_path")
    if any(part in _CREDENTIAL_SEGMENTS for part in parts[:-1]):
        reasons.add("credential_path")
    if name == ".env" or name.startswith(".env."):
        reasons.add("credential_path")
    if stem in {"credential", "credentials", "secret", "secrets", "id_rsa"}:
        reasons.add("credential_path")
    if name.endswith(_CREDENTIAL_SUFFIXES):
        reasons.add("credential_path")
    return reasons


def _parse_mode(mode):
    if isinstance(mode, OperatingMode):
        return mode
    if isinstance(mode, str):
        try:
            return OperatingMode(mode)
        except ValueError:
            return None
    return None


def _paths_for(item):
    return tuple(
        path for path in (item["old_path"], item["new_path"]) if path is not None
    )


def classify(mode, policy, candidate, evidence):
    """Classify one candidate without performing any external action.

    Arguments are intentionally typed and immutable. The policy and evidence
    must originate from trusted components; candidate.claims is ignored.
    """
    parsed_mode = _parse_mode(mode)
    if parsed_mode is None:
        return RiskResult(Decision.HOLD, ("unknown_mode",))

    try:
        allowed_paths, allowed_prefixes = _validate_policy(policy)
    except _InvalidInput as exc:
        return RiskResult(Decision.HOLD, (exc.reason,))

    if parsed_mode is OperatingMode.PAUSED:
        return RiskResult(Decision.HOLD, ("paused",))

    if not isinstance(candidate, Candidate):
        return RiskResult(Decision.HOLD, ("invalid_candidate",))
    try:
        _validate_revision(candidate.base_sha, "invalid_candidate")
        _validate_revision(candidate.head_sha, "invalid_candidate")
        if not candidate.changes:
            return RiskResult(Decision.HOLD, ("empty_changes",))
        normalized = _normalize_candidate_changes(candidate.changes)
    except _InvalidInput as exc:
        return RiskResult(Decision.HOLD, (exc.reason,))
    digest = _digest_normalized(normalized)

    if evidence is None:
        return RiskResult(Decision.HOLD, ("missing_verification",))
    if not isinstance(evidence, VerificationEvidence):
        return RiskResult(Decision.HOLD, ("invalid_evidence",))
    try:
        _validate_revision(evidence.head_sha, "invalid_evidence")
        _validate_revision(evidence.base_sha, "invalid_evidence")
        if not isinstance(evidence.policy_version, str) or not evidence.policy_version:
            raise _InvalidInput("invalid_evidence")
        if not isinstance(evidence.change_digest, str) or not re.match(
            r"^[0-9a-f]{64}$", evidence.change_digest
        ):
            raise _InvalidInput("invalid_evidence")
        if type(evidence.trusted) is not bool or type(evidence.verified) is not bool:
            raise _InvalidInput("invalid_evidence")
    except _InvalidInput as exc:
        return RiskResult(Decision.HOLD, (exc.reason,))

    if not evidence.trusted:
        return RiskResult(Decision.HOLD, ("untrusted_verification",))
    if not evidence.verified:
        return RiskResult(Decision.HOLD, ("verification_failed",))
    if evidence.head_sha != candidate.head_sha:
        return RiskResult(Decision.HOLD, ("stale_head",))
    if evidence.base_sha != candidate.base_sha:
        return RiskResult(Decision.HOLD, ("stale_base",))
    if evidence.policy_version != policy.version:
        return RiskResult(Decision.HOLD, ("policy_version_mismatch",))
    if evidence.change_digest != digest:
        return RiskResult(Decision.HOLD, ("stale_change_digest",))

    reasons = set()
    total_bytes = 0
    for item in normalized:
        status = item["status"]
        if status == "added":
            reasons.add("new_file")
        elif status == "removed":
            reasons.add("deletion")
        elif status == "renamed":
            reasons.add("rename")

        if item["kind"] == "symlink":
            reasons.add("symlink")
        elif item["kind"] == "submodule":
            reasons.add("submodule")
        elif item["kind"] != "file":
            reasons.add("unknown_file_kind")
        if item["binary"]:
            reasons.add("binary")
        reasons.update(_mode_risk(item))

        for path in _paths_for(item):
            reasons.update(_sensitive_reasons(path))
            if not _is_allowlisted(path, allowed_paths, allowed_prefixes):
                reasons.add("path_not_allowlisted")
            if _is_unusual_path(path):
                reasons.add("unusual_path")

        if item["size_bytes"] > policy.max_file_bytes:
            reasons.add("file_too_large")
        if item["additions"] > policy.max_additions:
            reasons.add("too_many_additions")
        if item["deletions"] > policy.max_deletions:
            reasons.add("too_many_deletions")
        total_bytes += item["size_bytes"]

    if len(normalized) > policy.max_files:
        reasons.add("too_many_files")
    if total_bytes > policy.max_total_bytes:
        reasons.add("diff_too_large")

    if reasons:
        return RiskResult(Decision.APPROVAL_REQUIRED, tuple(sorted(reasons)))
    if parsed_mode is OperatingMode.SUPERVISED:
        return RiskResult(Decision.APPROVAL_REQUIRED, ("supervised_mode",))
    return RiskResult(Decision.ELIGIBLE_FOR_AUTO_MERGE, ("routine_allowlisted",))


__all__ = [
    "POLICY_VERSION",
    "OperatingMode",
    "Decision",
    "Change",
    "Candidate",
    "Policy",
    "VerificationEvidence",
    "RiskResult",
    "classify",
    "compute_change_digest",
]