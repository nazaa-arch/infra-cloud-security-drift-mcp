"""Unit tests for cross-session security drift detection and approval gates."""

from __future__ import annotations

import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from drift_mcp.drift import DriftStore, DriftTracker
from drift_mcp.models import Severity
from drift_mcp.scanner import WorkspaceScanner


class TestDriftAndGates(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.workspace = Path(self.tmp_dir.name)
        self.state_file = self.workspace / ".drift-mcp" / "state.json"
        self.scanner = WorkspaceScanner()
        self.store = DriftStore(self.state_file)
        self.tracker = DriftTracker(self.store)

        (self.workspace / "Dockerfile").write_text(
            "FROM python:3.13.7-slim\nUSER 10001:10001\nCMD [\"python\"]\n",
            encoding="utf-8",
        )

    def tearDown(self) -> None:
        self.tmp_dir.cleanup()

    def test_baseline_init_drift_approval_expiry_and_revoke(self) -> None:
        # 1. Initialize clean baseline
        clean_summary = self.scanner.scan(self.workspace)
        snapshot = self.tracker.init_baseline(clean_summary, approved_by="alice")
        self.assertEqual(len(snapshot.findings), 0)

        # Re-initializing baseline should fail
        with self.assertRaises(RuntimeError):
            self.tracker.init_baseline(clean_summary)

        # 2. Introduce insecure IAM policy -> new CRITICAL drift blocks gate
        (self.workspace / "iam-policy.json").write_text(
            json.dumps(
                {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Sid": "BadWildcard",
                            "Effect": "Allow",
                            "Action": "*",
                            "Resource": "*",
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )

        drift_summary = self.scanner.scan(self.workspace)
        report = self.tracker.compare_drift(drift_summary, block_on_severity=Severity.HIGH)
        self.assertFalse(report.gate.passed)
        self.assertEqual(len(report.new_drifts), 1)
        self.assertIn("iam-policy.json", report.added_files)
        fp = report.new_drifts[0]["fingerprint"]

        # Promoting baseline without approval must be blocked
        with self.assertRaises(PermissionError):
            self.tracker.promote_baseline(
                drift_summary,
                approver="bob",
                reason="Attempting unapproved promotion",
            )

        # 3. Approve finding with 7-day expiry -> gate passes within window
        t0 = datetime(2026, 12, 17, 0, 0, tzinfo=timezone.utc)
        apr = self.tracker.approve_finding(
            fingerprint=fp,
            approver="sec-lead",
            reason="Break-glass migration window",
            ticket_id="SEC-901",
            expires_days=7,
            now=t0,
        )
        passed_report = self.tracker.compare_drift(
            drift_summary,
            block_on_severity=Severity.HIGH,
            now=t0 + timedelta(days=2),
        )
        self.assertTrue(passed_report.gate.passed)
        self.assertEqual(len(passed_report.approved_exceptions), 1)

        # 4. Past expiry -> gate blocks again automatically
        expired_report = self.tracker.compare_drift(
            drift_summary,
            block_on_severity=Severity.HIGH,
            now=t0 + timedelta(days=8),
        )
        self.assertFalse(expired_report.gate.passed)
        self.assertEqual(len(expired_report.expired_approvals), 1)

        # 5. Revoke approval even before expiry -> gate blocks
        revoked = self.tracker.revoke_approval(
            apr.approval_id,
            actor="sec-lead",
            reason="Exception withdrawn",
            now=t0 + timedelta(days=1),
        )
        self.assertEqual(revoked.status, "REVOKED")
        revoked_report = self.tracker.compare_drift(
            drift_summary,
            block_on_severity=Severity.HIGH,
            now=t0 + timedelta(days=2),
        )
        self.assertFalse(revoked_report.gate.passed)

        # 6. Remediate IAM policy -> drift resolved & gate passes, promotion succeeds
        (self.workspace / "iam-policy.json").write_text(
            json.dumps(
                {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Sid": "LeastPriv",
                            "Effect": "Allow",
                            "Action": ["s3:GetObject"],
                            "Resource": "arn:aws:s3:::logs/*",
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        fixed_summary = self.scanner.scan(self.workspace)
        promoted, promo_report = self.tracker.promote_baseline(
            fixed_summary,
            approver="sec-lead",
            reason="Remediated IAM policy",
            now=t0 + timedelta(days=3),
        )
        self.assertTrue(promo_report.gate.passed)
        self.assertEqual(len(promoted.findings), 0)
        audit_events = [e["event"] for e in self.store.get_audit_log(limit=20)]
        self.assertEqual(
            audit_events,
            [
                "BASELINE_INITIALIZED",
                "DRIFT_APPROVED",
                "APPROVAL_REVOKED",
                "BASELINE_PROMOTED",
            ],
        )


if __name__ == "__main__":
    unittest.main()
