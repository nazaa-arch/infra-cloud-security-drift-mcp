"""Cross-session security drift tracker, baseline store, and approval gate engine."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from drift_mcp.models import (
    ApprovalRecord,
    AuditSummary,
    BaselineSnapshot,
    DriftReport,
    GateResult,
    Severity,
    utc_now_iso,
)

DEFAULT_STATE_REL_PATH = Path(".drift-mcp") / "state.json"


def default_state_file(workspace_root: str | Path) -> Path:
    """Return default drift state file path inside a workspace."""
    return Path(workspace_root).resolve() / DEFAULT_STATE_REL_PATH


class DriftStore:
    """Persists baseline snapshots, approval gate waivers, and an append-only audit log."""

    def __init__(self, state_file: str | Path) -> None:
        self.state_file = Path(state_file).resolve()

    def load_state(self) -> dict[str, Any]:
        """Load state JSON from disk, returning empty structure if absent."""
        if not self.state_file.exists():
            return {
                "schema_version": 1,
                "baseline": None,
                "history": [],
                "approvals": [],
                "audit_log": [],
            }
        raw = json.loads(self.state_file.read_text(encoding="utf-8"))
        return {
            "schema_version": int(raw.get("schema_version", 1)),
            "baseline": raw.get("baseline"),
            "history": list(raw.get("history") or []),
            "approvals": list(raw.get("approvals") or []),
            "audit_log": list(raw.get("audit_log") or []),
        }

    def save_state(self, state: dict[str, Any]) -> None:
        """Persist state JSON atomically."""
        self.state_file.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = self.state_file.with_suffix(".tmp")
        tmp_path.write_text(json.dumps(state, indent=2, sort_keys=False) + "\n", encoding="utf-8")
        tmp_path.replace(self.state_file)

    def get_baseline(self) -> BaselineSnapshot | None:
        """Return active baseline snapshot if initialized."""
        state = self.load_state()
        if not state.get("baseline"):
            return None
        return BaselineSnapshot.from_dict(state["baseline"])

    def list_approvals(self) -> list[ApprovalRecord]:
        """Return all stored approval records."""
        state = self.load_state()
        return [ApprovalRecord.from_dict(item) for item in state["approvals"]]

    def get_audit_log(self, limit: int = 50) -> list[dict[str, Any]]:
        """Return recent immutable ledger events."""
        state = self.load_state()
        events = state["audit_log"]
        if limit <= 0:
            return []
        return list(events[-limit:])


class DriftTracker:
    """Computes cross-session security drift and enforces approval gates."""

    def __init__(self, store: DriftStore) -> None:
        self.store = store

    def init_baseline(
        self,
        summary: AuditSummary,
        approved_by: str = "system-init",
        note: str = "Initial security baseline",
    ) -> BaselineSnapshot:
        """Initialize the baseline snapshot if none exists (or overwrite only when absent)."""
        state = self.store.load_state()
        if state.get("baseline") is not None:
            raise RuntimeError(
                "Baseline already exists. Use promote_baseline() through the approval gate to update it."
            )
        snapshot = BaselineSnapshot(
            snapshot_id=f"base-{uuid.uuid4().hex[:10]}",
            created_at=utc_now_iso(),
            workspace_root=summary.workspace_root,
            findings=[f.to_dict() for f in summary.findings],
            config_hashes=dict(summary.config_hashes),
            approved_by=approved_by,
            note=note,
        )
        state["baseline"] = snapshot.to_dict()
        state["audit_log"].append(
            {
                "timestamp": snapshot.created_at,
                "event": "BASELINE_INITIALIZED",
                "actor": approved_by,
                "snapshot_id": snapshot.snapshot_id,
                "finding_count": len(snapshot.findings),
                "note": note,
            }
        )
        self.store.save_state(state)
        return snapshot

    def promote_baseline(
        self,
        summary: AuditSummary,
        approver: str,
        reason: str,
        block_on_severity: Severity = Severity.HIGH,
        force: bool = False,
        now: datetime | None = None,
    ) -> tuple[BaselineSnapshot, DriftReport]:
        """Promote current scan to new baseline only if the approval gate passes (unless forced)."""
        if not approver.strip() or not reason.strip():
            raise ValueError("Baseline promotion requires both --approver and --reason.")

        report = self.compare_drift(summary, block_on_severity=block_on_severity, now=now)
        if not report.gate.passed and not force:
            raise PermissionError(
                "Approval gate blocked baseline promotion: " + "; ".join(report.gate.reasons)
            )

        state = self.store.load_state()
        if state.get("baseline"):
            state["history"].append(state["baseline"])

        snapshot = BaselineSnapshot(
            snapshot_id=f"base-{uuid.uuid4().hex[:10]}",
            created_at=utc_now_iso(),
            workspace_root=summary.workspace_root,
            findings=[f.to_dict() for f in summary.findings],
            config_hashes=dict(summary.config_hashes),
            approved_by=approver.strip(),
            note=reason.strip(),
        )
        state["baseline"] = snapshot.to_dict()
        state["audit_log"].append(
            {
                "timestamp": snapshot.created_at,
                "event": "BASELINE_PROMOTED",
                "actor": approver.strip(),
                "snapshot_id": snapshot.snapshot_id,
                "finding_count": len(snapshot.findings),
                "forced": force,
                "reason": reason.strip(),
            }
        )
        self.store.save_state(state)
        return snapshot, report

    def approve_finding(
        self,
        fingerprint: str,
        approver: str,
        reason: str,
        ticket_id: str = "",
        expires_days: int | None = None,
        rule_id: str = "",
        resource: str = "",
        now: datetime | None = None,
    ) -> ApprovalRecord:
        """Record an explicit human approval waiver for a finding fingerprint."""
        fp = fingerprint.strip().lower()
        if not fp:
            raise ValueError("Fingerprint must not be empty.")
        if not approver.strip() or not reason.strip():
            raise ValueError("Approval requires both approver and reason.")

        current_time = now or datetime.now(timezone.utc)
        expires_at: str | None = None
        if expires_days is not None:
            if expires_days <= 0:
                raise ValueError("expires_days must be a positive integer.")
            expires_at = (
                (current_time + timedelta(days=expires_days))
                .replace(microsecond=0)
                .isoformat()
            )

        state = self.store.load_state()
        # Try enriching rule_id/resource from baseline if not passed explicitly
        if (not rule_id or not resource) and state.get("baseline"):
            for item in state["baseline"].get("findings", []):
                if item.get("fingerprint") == fp:
                    rule_id = rule_id or str(item.get("rule_id", ""))
                    resource = resource or str(item.get("resource", ""))
                    break

        record = ApprovalRecord(
            approval_id=f"apr-{uuid.uuid4().hex[:10]}",
            fingerprint=fp,
            rule_id=rule_id,
            resource=resource,
            approver=approver.strip(),
            reason=reason.strip(),
            ticket_id=ticket_id.strip(),
            created_at=current_time.replace(microsecond=0).isoformat(),
            expires_at=expires_at,
            status="APPROVED",
        )
        state["approvals"].append(record.to_dict())
        state["audit_log"].append(
            {
                "timestamp": record.created_at,
                "event": "DRIFT_APPROVED",
                "actor": record.approver,
                "approval_id": record.approval_id,
                "fingerprint": record.fingerprint,
                "ticket_id": record.ticket_id,
                "expires_at": record.expires_at,
                "reason": record.reason,
            }
        )
        self.store.save_state(state)
        return record

    def revoke_approval(
        self,
        approval_id: str,
        actor: str,
        reason: str,
        now: datetime | None = None,
    ) -> ApprovalRecord:
        """Revoke an existing approval waiver so the gate re-enforces the finding."""
        if not actor.strip() or not reason.strip():
            raise ValueError("Revoking an approval requires both actor and reason.")

        state = self.store.load_state()
        current_time = (now or datetime.now(timezone.utc)).replace(microsecond=0).isoformat()
        target_rec: ApprovalRecord | None = None

        for idx, item in enumerate(state["approvals"]):
            if item.get("approval_id") == approval_id:
                rec = ApprovalRecord.from_dict(item)
                rec.status = "REVOKED"
                rec.revoked_at = current_time
                rec.revoked_by = actor.strip()
                rec.revoke_reason = reason.strip()
                state["approvals"][idx] = rec.to_dict()
                target_rec = rec
                break

        if target_rec is None:
            raise KeyError(f"Approval ID '{approval_id}' not found.")

        state["audit_log"].append(
            {
                "timestamp": current_time,
                "event": "APPROVAL_REVOKED",
                "actor": actor.strip(),
                "approval_id": target_rec.approval_id,
                "fingerprint": target_rec.fingerprint,
                "reason": reason.strip(),
            }
        )
        self.store.save_state(state)
        return target_rec

    def compare_drift(
        self,
        summary: AuditSummary,
        block_on_severity: Severity = Severity.HIGH,
        now: datetime | None = None,
    ) -> DriftReport:
        """Compare current scan against stored baseline and evaluate the approval gate."""
        current_time = now or datetime.now(timezone.utc)
        baseline = self.store.get_baseline()
        approvals = self.store.list_approvals()

        active_by_fp: dict[str, ApprovalRecord] = {}
        expired_list: list[dict[str, Any]] = []
        for rec in approvals:
            if rec.is_active(current_time):
                active_by_fp[rec.fingerprint] = rec
            elif rec.status == "APPROVED" and rec.is_expired(current_time):
                expired_list.append(rec.to_dict())

        current_by_fp = {f.fingerprint: f.to_dict() for f in summary.findings}

        if baseline is None:
            # Without a baseline, every finding above threshold is unapproved unless explicitly waived.
            new_drifts = list(current_by_fp.values())
            resolved_drifts: list[dict[str, Any]] = []
            unchanged: list[dict[str, Any]] = []
            modified_files: list[str] = []
            added_files = list(summary.files_scanned)
            removed_files: list[str] = []
        else:
            baseline_by_fp = {
                str(item["fingerprint"]): item
                for item in baseline.findings
                if "fingerprint" in item
            }
            new_drifts = [
                item for fp, item in current_by_fp.items() if fp not in baseline_by_fp
            ]
            resolved_drifts = [
                item for fp, item in baseline_by_fp.items() if fp not in current_by_fp
            ]
            unchanged = [
                item for fp, item in current_by_fp.items() if fp in baseline_by_fp
            ]

            base_hashes = baseline.config_hashes
            curr_hashes = summary.config_hashes
            added_files = sorted(k for k in curr_hashes if k not in base_hashes)
            removed_files = sorted(k for k in base_hashes if k not in curr_hashes)
            modified_files = sorted(
                k for k in curr_hashes if k in base_hashes and curr_hashes[k] != base_hashes[k]
            )

        approved_exceptions: list[dict[str, Any]] = []
        unapproved_drifts: list[dict[str, Any]] = []
        blocking_findings: list[dict[str, Any]] = []

        for item in new_drifts:
            fp = item["fingerprint"]
            sev = Severity.from_str(str(item["severity"]))
            active_apr = active_by_fp.get(fp)
            if active_apr is not None:
                enriched = dict(item)
                enriched["approval"] = active_apr.to_dict()
                approved_exceptions.append(enriched)
            else:
                unapproved_drifts.append(item)
                if sev.rank >= block_on_severity.rank:
                    blocking_findings.append(item)

        reasons: list[str] = []
        if baseline is None:
            reasons.append(
                "No baseline snapshot initialized; all findings are treated as unbaselined drift."
            )
        if blocking_findings:
            reasons.append(
                f"{len(blocking_findings)} unapproved drift finding(s) meet or exceed severity threshold {block_on_severity.value}."
            )
        if expired_list:
            expired_fps = {rec["fingerprint"] for rec in expired_list}
            reopened = [f for f in blocking_findings if f["fingerprint"] in expired_fps]
            if reopened:
                reasons.append(
                    f"{len(reopened)} blocking drift(s) have expired approval waivers and require re-approval."
                )

        passed = len(blocking_findings) == 0
        if passed and not reasons:
            reasons.append(
                f"Gate passed: 0 unapproved drift findings >= {block_on_severity.value}."
            )
        elif passed:
            reasons.append(
                f"Gate passed: 0 blocking unapproved findings >= {block_on_severity.value}."
            )

        gate = GateResult(
            passed=passed,
            block_on_severity=block_on_severity,
            blocking_findings=blocking_findings,
            approved_findings=approved_exceptions,
            reasons=reasons,
        )

        return DriftReport(
            baseline_exists=baseline is not None,
            baseline_id=baseline.snapshot_id if baseline else None,
            scanned_at=summary.scanned_at,
            new_drifts=new_drifts,
            resolved_drifts=resolved_drifts,
            unchanged_findings=unchanged,
            approved_exceptions=approved_exceptions,
            unapproved_drifts=unapproved_drifts,
            expired_approvals=expired_list,
            modified_files=modified_files,
            added_files=added_files,
            removed_files=removed_files,
            gate=gate,
        )
