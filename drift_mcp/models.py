"""Core domain models for security findings, drift snapshots, and approval gates."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Ordered finding severity levels."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    @property
    def rank(self) -> int:
        """Return numeric priority rank (higher means more severe)."""
        ranks = {
            Severity.CRITICAL: 5,
            Severity.HIGH: 4,
            Severity.MEDIUM: 3,
            Severity.LOW: 2,
            Severity.INFO: 1,
        }
        return ranks[self]

    @classmethod
    def from_str(cls, value: str) -> Severity:
        """Parse severity case-insensitively."""
        normalized = value.strip().upper()
        try:
            return cls(normalized)
        except ValueError as exc:
            valid = ", ".join(item.value for item in cls)
            raise ValueError(f"Invalid severity '{value}'. Expected one of: {valid}") from exc


class Domain(str, Enum):
    """Supported infrastructure audit domains."""

    IAM = "iam"
    DOCKER = "docker"
    KUBERNETES = "kubernetes"

    @classmethod
    def from_str(cls, value: str) -> Domain:
        """Parse domain alias case-insensitively."""
        normalized = value.strip().lower()
        if normalized in ("k8s", "kube", "kubernetes"):
            return cls.KUBERNETES
        if normalized in ("docker", "compose", "container"):
            return cls.DOCKER
        if normalized in ("iam", "aws-iam"):
            return cls.IAM
        raise ValueError(f"Invalid domain '{value}'. Expected: iam, docker, kubernetes")


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def parse_iso_datetime(value: str) -> datetime:
    """Parse an ISO-8601 timestamp string into a timezone-aware UTC datetime."""
    normalized = value.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    dt = datetime.fromisoformat(normalized)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def compute_fingerprint(rule_id: str, domain: str, file_path: str, resource: str) -> str:
    """Compute a stable 16-char SHA-256 fingerprint for a security finding."""
    normalized_path = file_path.replace("\\", "/").lstrip("./")
    payload = f"{rule_id}|{domain}|{normalized_path}|{resource}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


@dataclass(frozen=True)
class Finding:
    """Single security finding produced by a read-only auditor."""

    rule_id: str
    domain: Domain
    severity: Severity
    title: str
    description: str
    file_path: str
    resource: str
    remediation: str
    line: int | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def fingerprint(self) -> str:
        """Return deterministic fingerprint used for drift tracking & approvals."""
        return compute_fingerprint(
            self.rule_id,
            self.domain.value,
            self.file_path,
            self.resource,
        )

    def to_dict(self) -> dict[str, Any]:
        """Serialize finding into JSON-compatible dictionary."""
        return {
            "fingerprint": self.fingerprint,
            "rule_id": self.rule_id,
            "domain": self.domain.value,
            "severity": self.severity.value,
            "title": self.title,
            "description": self.description,
            "file_path": self.file_path.replace("\\", "/"),
            "resource": self.resource,
            "remediation": self.remediation,
            "line": self.line,
            "metadata": self.metadata,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Finding:
        """Deserialize finding from stored JSON dictionary."""
        return cls(
            rule_id=str(data["rule_id"]),
            domain=Domain.from_str(str(data["domain"])),
            severity=Severity.from_str(str(data["severity"])),
            title=str(data["title"]),
            description=str(data["description"]),
            file_path=str(data["file_path"]),
            resource=str(data["resource"]),
            remediation=str(data["remediation"]),
            line=data.get("line"),
            metadata=dict(data.get("metadata") or {}),
        )


@dataclass
class ApprovalRecord:
    """Human-authorized exception or approval gate waiver for a finding fingerprint."""

    approval_id: str
    fingerprint: str
    rule_id: str
    resource: str
    approver: str
    reason: str
    created_at: str
    ticket_id: str = ""
    expires_at: str | None = None
    status: str = "APPROVED"
    revoked_at: str | None = None
    revoked_by: str | None = None
    revoke_reason: str | None = None

    def is_expired(self, now: datetime | None = None) -> bool:
        """Return True when the approval has an expiry timestamp in the past."""
        if not self.expires_at:
            return False
        current = now or datetime.now(timezone.utc)
        return current >= parse_iso_datetime(self.expires_at)

    def is_active(self, now: datetime | None = None) -> bool:
        """Return True only when approved and not revoked or expired."""
        return self.status == "APPROVED" and not self.is_expired(now)

    def to_dict(self) -> dict[str, Any]:
        """Serialize approval record."""
        return {
            "approval_id": self.approval_id,
            "fingerprint": self.fingerprint,
            "rule_id": self.rule_id,
            "resource": self.resource,
            "approver": self.approver,
            "reason": self.reason,
            "ticket_id": self.ticket_id,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "status": self.status,
            "revoked_at": self.revoked_at,
            "revoked_by": self.revoked_by,
            "revoke_reason": self.revoke_reason,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ApprovalRecord:
        """Deserialize approval record."""
        return cls(
            approval_id=str(data["approval_id"]),
            fingerprint=str(data["fingerprint"]),
            rule_id=str(data.get("rule_id", "")),
            resource=str(data.get("resource", "")),
            approver=str(data["approver"]),
            reason=str(data["reason"]),
            created_at=str(data["created_at"]),
            ticket_id=str(data.get("ticket_id", "")),
            expires_at=data.get("expires_at"),
            status=str(data.get("status", "APPROVED")),
            revoked_at=data.get("revoked_at"),
            revoked_by=data.get("revoked_by"),
            revoke_reason=data.get("revoke_reason"),
        )


@dataclass
class BaselineSnapshot:
    """Stored baseline snapshot of audited configs and accepted finding fingerprints."""

    snapshot_id: str
    created_at: str
    workspace_root: str
    findings: list[dict[str, Any]]
    config_hashes: dict[str, str]
    approved_by: str = "system-init"
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize snapshot."""
        return {
            "snapshot_id": self.snapshot_id,
            "created_at": self.created_at,
            "workspace_root": self.workspace_root,
            "findings": self.findings,
            "config_hashes": self.config_hashes,
            "approved_by": self.approved_by,
            "note": self.note,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> BaselineSnapshot:
        """Deserialize snapshot."""
        return cls(
            snapshot_id=str(data["snapshot_id"]),
            created_at=str(data["created_at"]),
            workspace_root=str(data["workspace_root"]),
            findings=list(data.get("findings") or []),
            config_hashes=dict(data.get("config_hashes") or {}),
            approved_by=str(data.get("approved_by", "system-init")),
            note=str(data.get("note", "")),
        )


@dataclass
class AuditSummary:
    """Summary of a read-only workspace scan."""

    workspace_root: str
    scanned_at: str
    files_scanned: list[str]
    config_hashes: dict[str, str]
    findings: list[Finding]

    @property
    def severity_counts(self) -> dict[str, int]:
        """Count findings by severity level."""
        counts = {sev.value: 0 for sev in Severity}
        for finding in self.findings:
            counts[finding.severity.value] += 1
        return counts

    def to_dict(self) -> dict[str, Any]:
        """Serialize audit summary."""
        return {
            "workspace_root": self.workspace_root,
            "scanned_at": self.scanned_at,
            "files_scanned": self.files_scanned,
            "file_count": len(self.files_scanned),
            "finding_count": len(self.findings),
            "severity_counts": self.severity_counts,
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass
class GateResult:
    """Result of evaluating an approval gate against detected security drift."""

    passed: bool
    block_on_severity: Severity
    blocking_findings: list[dict[str, Any]]
    approved_findings: list[dict[str, Any]]
    reasons: list[str]

    def to_dict(self) -> dict[str, Any]:
        """Serialize gate evaluation result."""
        return {
            "passed": self.passed,
            "block_on_severity": self.block_on_severity.value,
            "blocking_count": len(self.blocking_findings),
            "approved_count": len(self.approved_findings),
            "blocking_findings": self.blocking_findings,
            "approved_findings": self.approved_findings,
            "reasons": self.reasons,
        }


@dataclass
class DriftReport:
    """Cross-session security drift report comparing current scan to stored baseline."""

    baseline_exists: bool
    baseline_id: str | None
    scanned_at: str
    new_drifts: list[dict[str, Any]]
    resolved_drifts: list[dict[str, Any]]
    unchanged_findings: list[dict[str, Any]]
    approved_exceptions: list[dict[str, Any]]
    unapproved_drifts: list[dict[str, Any]]
    expired_approvals: list[dict[str, Any]]
    modified_files: list[str]
    added_files: list[str]
    removed_files: list[str]
    gate: GateResult

    def to_dict(self) -> dict[str, Any]:
        """Serialize drift report."""
        return {
            "baseline_exists": self.baseline_exists,
            "baseline_id": self.baseline_id,
            "scanned_at": self.scanned_at,
            "summary": {
                "new_drifts": len(self.new_drifts),
                "resolved_drifts": len(self.resolved_drifts),
                "unchanged_findings": len(self.unchanged_findings),
                "approved_exceptions": len(self.approved_exceptions),
                "unapproved_drifts": len(self.unapproved_drifts),
                "expired_approvals": len(self.expired_approvals),
                "gate_passed": self.gate.passed,
            },
            "config_changes": {
                "modified_files": self.modified_files,
                "added_files": self.added_files,
                "removed_files": self.removed_files,
            },
            "new_drifts": self.new_drifts,
            "resolved_drifts": self.resolved_drifts,
            "unchanged_findings": self.unchanged_findings,
            "approved_exceptions": self.approved_exceptions,
            "unapproved_drifts": self.unapproved_drifts,
            "expired_approvals": self.expired_approvals,
            "gate": self.gate.to_dict(),
        }
