"""CLI integration tests for `python -m drift_mcp`."""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from drift_mcp.cli import main


class TestCli(unittest.TestCase):
    def _run_cli(self, argv: list[str]) -> tuple[int, str, str]:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = main(argv)
        return code, stdout.getvalue(), stderr.getvalue()

    def test_cli_audit_baseline_drift_approve_gate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "ws"
            ws.mkdir()
            state = Path(tmp) / "state.json"

            # Clean initial workspace
            (ws / "Dockerfile").write_text(
                "FROM python:3.13.7-slim\nUSER 10001:10001\n",
                encoding="utf-8",
            )
            code, out, _ = self._run_cli(["audit", str(ws), "--format", "json", "--fail-on", "HIGH"])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out)["finding_count"], 0)

            code, _, _ = self._run_cli(["--state-file", str(state), "baseline", "init", str(ws)])
            self.assertEqual(code, 0)

            # Introduce insecure Dockerfile -> gate returns exit code 2
            (ws / "Dockerfile").write_text("FROM python:latest\nEXPOSE 22\n", encoding="utf-8")
            code, gate_out, _ = self._run_cli(
                ["--state-file", str(state), "gate", str(ws), "--format", "json"]
            )
            self.assertEqual(code, 2)
            gate_json = json.loads(gate_out)
            self.assertFalse(gate_json["passed"])
            fp = gate_json["blocking_findings"][0]["fingerprint"]

            # Approve the blocking finding
            code, apr_out, _ = self._run_cli(
                [
                    "--state-file",
                    str(state),
                    "approve",
                    fp,
                    "--path",
                    str(ws),
                    "--approver",
                    "lead@acme.io",
                    "--reason",
                    "Temporary debug container",
                    "--ticket",
                    "OPS-77",
                ]
            )
            self.assertEqual(code, 0)
            apr_id = json.loads(apr_out)["approval_id"]

            # Gate passes after approval
            code, _, _ = self._run_cli(["--state-file", str(state), "gate", str(ws)])
            self.assertEqual(code, 0)

            # Revoke approval -> gate blocks again
            code, _, _ = self._run_cli(
                [
                    "--state-file",
                    str(state),
                    "revoke",
                    apr_id,
                    "--path",
                    str(ws),
                    "--actor",
                    "lead@acme.io",
                    "--reason",
                    "Closing temporary exception",
                ]
            )
            self.assertEqual(code, 0)
            code, _, _ = self._run_cli(["--state-file", str(state), "gate", str(ws)])
            self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
