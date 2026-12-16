"""Command-line interface for Infra & Cloud Security Drift-Tracker MCP."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from drift_mcp.drift import DriftStore, DriftTracker, default_state_file
from drift_mcp.mcp_server import ReadOnlyDriftMcpServer
from drift_mcp.models import AuditSummary, Domain, DriftReport, Severity
from drift_mcp.scanner import WorkspaceScanner


def _format_audit_text(summary: AuditSummary) -> str:
    lines = [
        f"Security Audit: {summary.workspace_root}",
        f"Scanned files: {len(summary.files_scanned)} | Findings: {len(summary.findings)}",
        "Severity summary: "
        + ", ".join(f"{k}={v}" for k, v in summary.severity_counts.items() if v > 0 or k in ("CRITICAL", "HIGH")),
    ]
    if summary.findings:
        lines.append("")
        for f in summary.findings:
            loc = f"{f.file_path}:{f.line}" if f.line else f.file_path
            lines.append(
                f"[{f.severity.value}] {f.rule_id} ({f.domain.value}) fp={f.fingerprint} :: {f.title}"
            )
            lines.append(f"  location: {loc} | resource: {f.resource}")
            lines.append(f"  remediation: {f.remediation}")
    return "\n".join(lines)


def _format_drift_text(report: DriftReport) -> str:
    lines = [
        f"Security Drift Report (baseline={report.baseline_id or 'NONE'})",
        f"New drifts: {len(report.new_drifts)} | Unapproved: {len(report.unapproved_drifts)} | "
        f"Approved waivers: {len(report.approved_exceptions)} | Resolved: {len(report.resolved_drifts)}",
        f"Gate status: {'PASSED' if report.gate.passed else 'BLOCKED'} "
        f"(threshold={report.gate.block_on_severity.value})",
    ]
    for reason in report.gate.reasons:
        lines.append(f"  - {reason}")
    if report.gate.blocking_findings:
        lines.append("\nBlocking unapproved findings:")
        for item in report.gate.blocking_findings:
            lines.append(
                f"  [{item['severity']}] {item['rule_id']} fp={item['fingerprint']} "
                f"({item['file_path']} :: {item['resource']})"
            )
    return "\n".join(lines)


def _resolve_state_path(target_path: str, explicit_state: str | None) -> Path:
    if explicit_state:
        return Path(explicit_state).resolve()
    target = Path(target_path).resolve()
    root = target.parent if target.is_file() else target
    return default_state_file(root)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="drift-mcp",
        description="Read-only MCP server & CLI auditing IAM, Docker, and Kubernetes configs with drift approval gates.",
    )
    parser.add_argument(
        "--state-file",
        help="Path to drift state JSON file (default: <workspace>/.drift-mcp/state.json).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # audit
    p_audit = sub.add_parser("audit", help="Run a read-only security audit.")
    p_audit.add_argument("path", nargs="?", default=".", help="Workspace or file to audit.")
    p_audit.add_argument(
        "--domain",
        choices=["all", "iam", "docker", "k8s", "kubernetes"],
        default="all",
        help="Audit domain filter.",
    )
    p_audit.add_argument("--format", choices=["text", "json"], default="text")
    p_audit.add_argument(
        "--fail-on",
        choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"],
        help="Exit non-zero if any finding meets or exceeds this severity.",
    )

    # baseline
    p_base = sub.add_parser("baseline", help="Manage baseline snapshots.")
    base_sub = p_base.add_subparsers(dest="baseline_cmd", required=True)

    p_base_init = base_sub.add_parser("init", help="Initialize initial baseline snapshot.")
    p_base_init.add_argument("path", nargs="?", default=".")
    p_base_init.add_argument("--approver", default="system-init")
    p_base_init.add_argument("--note", default="Initial baseline snapshot")
    p_base_init.add_argument("--format", choices=["text", "json"], default="text")

    p_base_show = base_sub.add_parser("show", help="Show active baseline snapshot.")
    p_base_show.add_argument("path", nargs="?", default=".")

    p_base_promote = base_sub.add_parser("promote", help="Promote current scan to baseline via approval gate.")
    p_base_promote.add_argument("path", nargs="?", default=".")
    p_base_promote.add_argument("--approver", required=True)
    p_base_promote.add_argument("--reason", required=True)
    p_base_promote.add_argument("--block-on", default="HIGH")
    p_base_promote.add_argument("--force", action="store_true")

    # drift
    p_drift = sub.add_parser("drift", help="Compare current configs against baseline.")
    p_drift.add_argument("path", nargs="?", default=".")
    p_drift.add_argument("--block-on", default="HIGH")
    p_drift.add_argument("--format", choices=["text", "json"], default="text")

    # gate
    p_gate = sub.add_parser("gate", help="Evaluate approval gate (exits 2 when blocked).")
    p_gate.add_argument("path", nargs="?", default=".")
    p_gate.add_argument("--block-on", default="HIGH")
    p_gate.add_argument("--format", choices=["text", "json"], default="text")

    # approve
    p_approve = sub.add_parser("approve", help="Approve a drift finding fingerprint with justification.")
    p_approve.add_argument("fingerprint", help="Finding fingerprint to approve.")
    p_approve.add_argument("--path", default=".", help="Workspace path to locate state file.")
    p_approve.add_argument("--approver", required=True)
    p_approve.add_argument("--reason", required=True)
    p_approve.add_argument("--ticket", default="")
    p_approve.add_argument("--expires-days", type=int)

    # revoke
    p_revoke = sub.add_parser("revoke", help="Revoke an existing approval record.")
    p_revoke.add_argument("approval_id")
    p_revoke.add_argument("--path", default=".")
    p_revoke.add_argument("--actor", required=True)
    p_revoke.add_argument("--reason", required=True)

    # approvals
    p_aprs = sub.add_parser("approvals", help="List stored approval waivers.")
    p_aprs.add_argument("path", nargs="?", default=".")
    p_aprs.add_argument("--all", action="store_true", help="Include expired and revoked approvals.")
    p_aprs.add_argument("--format", choices=["text", "json"], default="json")

    # mcp
    p_mcp = sub.add_parser("mcp", help="Start the read-only MCP JSON-RPC 2.0 stdio server.")
    p_mcp.add_argument("--workspace", default=".", help="Default workspace root.")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    scanner = WorkspaceScanner()

    if args.command == "audit":
        domains = None if args.domain == "all" else [Domain.from_str(args.domain)]
        summary = scanner.scan(args.path, domains=domains)
        if args.format == "json":
            print(json.dumps(summary.to_dict(), indent=2))
        else:
            print(_format_audit_text(summary))
        if args.fail_on:
            threshold = Severity.from_str(args.fail_on)
            if any(f.severity.rank >= threshold.rank for f in summary.findings):
                return 2
        return 0

    if args.command == "baseline":
        state_path = _resolve_state_path(args.path, args.state_file)
        tracker = DriftTracker(DriftStore(state_path))
        if args.baseline_cmd == "init":
            summary = scanner.scan(args.path)
            snapshot = tracker.init_baseline(summary, approved_by=args.approver, note=args.note)
            if args.format == "json":
                print(json.dumps(snapshot.to_dict(), indent=2))
            else:
                print(f"Baseline initialized: {snapshot.snapshot_id} ({len(snapshot.findings)} findings)")
            return 0
        if args.baseline_cmd == "show":
            baseline = tracker.store.get_baseline()
            print(json.dumps(baseline.to_dict() if baseline else None, indent=2))
            return 0
        if args.baseline_cmd == "promote":
            summary = scanner.scan(args.path)
            block_on = Severity.from_str(args.block_on)
            try:
                snapshot, _ = tracker.promote_baseline(
                    summary,
                    approver=args.approver,
                    reason=args.reason,
                    block_on_severity=block_on,
                    force=args.force,
                )
            except PermissionError as exc:
                print(f"GATE BLOCKED: {exc}", file=sys.stderr)
                return 2
            print(json.dumps(snapshot.to_dict(), indent=2))
            return 0

    if args.command in ("drift", "gate"):
        state_path = _resolve_state_path(args.path, args.state_file)
        tracker = DriftTracker(DriftStore(state_path))
        summary = scanner.scan(args.path)
        block_on = Severity.from_str(args.block_on)
        report = tracker.compare_drift(summary, block_on_severity=block_on)
        if args.format == "json":
            payload = report.gate.to_dict() if args.command == "gate" else report.to_dict()
            print(json.dumps(payload, indent=2))
        else:
            print(_format_drift_text(report))
        if args.command == "gate" and not report.gate.passed:
            return 2
        return 0

    if args.command == "approve":
        state_path = _resolve_state_path(args.path, args.state_file)
        tracker = DriftTracker(DriftStore(state_path))
        rec = tracker.approve_finding(
            fingerprint=args.fingerprint,
            approver=args.approver,
            reason=args.reason,
            ticket_id=args.ticket,
            expires_days=args.expires_days,
        )
        print(json.dumps(rec.to_dict(), indent=2))
        return 0

    if args.command == "revoke":
        state_path = _resolve_state_path(args.path, args.state_file)
        tracker = DriftTracker(DriftStore(state_path))
        rec = tracker.revoke_approval(
            approval_id=args.approval_id,
            actor=args.actor,
            reason=args.reason,
        )
        print(json.dumps(rec.to_dict(), indent=2))
        return 0

    if args.command == "approvals":
        state_path = _resolve_state_path(args.path, args.state_file)
        store = DriftStore(state_path)
        records = store.list_approvals()
        if not args.all:
            records = [r for r in records if r.is_active()]
        if args.format == "json":
            print(json.dumps([r.to_dict() for r in records], indent=2))
        else:
            for r in records:
                print(f"{r.approval_id} fp={r.fingerprint} status={r.status} approver={r.approver} reason={r.reason}")
        return 0

    if args.command == "mcp":
        server = ReadOnlyDriftMcpServer(
            workspace_root=args.workspace,
            state_file=args.state_file,
        )
        server.serve_stdio()
        return 0

    return 1
