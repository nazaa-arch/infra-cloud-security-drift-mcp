"""Read-only Model Context Protocol (MCP) JSON-RPC 2.0 stdio server."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, BinaryIO

from drift_mcp import __version__
from drift_mcp.drift import DriftStore, DriftTracker, default_state_file
from drift_mcp.models import Domain, Severity
from drift_mcp.scanner import WorkspaceScanner

PROTOCOL_VERSION = "2024-11-05"


def _tool_definitions() -> list[dict[str, Any]]:
    """Return read-only MCP tool schemas exposed to IDE/agent clients."""
    return [
        {
            "name": "audit_workspace",
            "description": (
                "Read-only security audit of IAM, Docker, and Kubernetes configurations in a workspace."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Target directory or file path (defaults to server workspace).",
                    },
                    "domains": {
                        "type": "array",
                        "items": {"type": "string", "enum": ["iam", "docker", "kubernetes"]},
                        "description": "Optional subset of audit domains.",
                    },
                },
            },
        },
        {
            "name": "audit_iam",
            "description": "Read-only audit of AWS/cloud IAM policy and role definitions.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "Target path to audit."}
                },
            },
        },
        {
            "name": "audit_docker",
            "description": "Read-only audit of Dockerfiles and docker-compose manifests.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "Target path to audit."}
                },
            },
        },
        {
            "name": "audit_kubernetes",
            "description": "Read-only audit of Kubernetes workload PodSecurity and RBAC manifests.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "Target path to audit."}
                },
            },
        },
        {
            "name": "detect_security_drift",
            "description": (
                "Compare current read-only audit findings against the stored baseline snapshot "
                "to detect new, resolved, and unchanged security drift across sessions."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "Target workspace path."},
                    "block_on": {
                        "type": "string",
                        "enum": ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"],
                        "description": "Minimum severity that blocks the approval gate (default HIGH).",
                    },
                },
            },
        },
        {
            "name": "evaluate_approval_gate",
            "description": (
                "Evaluate whether unapproved security drift blocks deployment or baseline promotion."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "Target workspace path."},
                    "block_on": {
                        "type": "string",
                        "enum": ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"],
                        "description": "Blocking severity threshold (default HIGH).",
                    },
                },
            },
        },
        {
            "name": "list_approval_exceptions",
            "description": (
                "Read-only inspection of approved, expired, and revoked drift waivers and audit log."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "include_inactive": {
                        "type": "boolean",
                        "description": "Include expired and revoked records (default true).",
                    },
                    "log_limit": {
                        "type": "integer",
                        "description": "Max recent audit log entries to return (default 20).",
                    },
                },
            },
        },
    ]


def _resource_definitions() -> list[dict[str, Any]]:
    """Return read-only MCP resources for baseline, approvals, and audit log."""
    return [
        {
            "uri": "drift://baseline/current",
            "name": "Current Security Baseline",
            "description": "Active baseline snapshot of approved configuration hashes and findings.",
            "mimeType": "application/json",
        },
        {
            "uri": "drift://approvals/active",
            "name": "Active Drift Approvals",
            "description": "Currently active human-authorized drift waivers.",
            "mimeType": "application/json",
        },
        {
            "uri": "drift://audit-log/recent",
            "name": "Drift Gate Audit Log",
            "description": "Append-only log of baseline and approval gate events.",
            "mimeType": "application/json",
        },
    ]


class ReadOnlyDriftMcpServer:
    """Strict read-only MCP server implementing JSON-RPC 2.0 over stdio."""

    def __init__(
        self,
        workspace_root: str | Path = ".",
        state_file: str | Path | None = None,
    ) -> None:
        self.workspace_root = Path(workspace_root).resolve()
        resolved_state = (
            Path(state_file).resolve()
            if state_file is not None
            else default_state_file(self.workspace_root)
        )
        self.scanner = WorkspaceScanner()
        self.store = DriftStore(resolved_state)
        self.tracker = DriftTracker(self.store)

    def _resolve_target(self, raw_path: str | None) -> Path:
        if not raw_path:
            return self.workspace_root
        candidate = Path(raw_path)
        if not candidate.is_absolute():
            candidate = self.workspace_root / candidate
        return candidate.resolve()

    def handle_message(self, msg: dict[str, Any]) -> dict[str, Any] | None:
        """Process one JSON-RPC 2.0 request/notification and return response dict or None."""
        msg_id = msg.get("id")
        method = msg.get("method")
        params = msg.get("params") or {}

        if not isinstance(method, str):
            return self._error(msg_id, -32600, "Invalid Request: missing method")

        # Notifications have no 'id' and must not return a response body
        if msg_id is None:
            return None

        try:
            if method == "initialize":
                result = {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {
                        "tools": {"listChanged": False},
                        "resources": {"subscribe": False, "listChanged": False},
                    },
                    "serverInfo": {
                        "name": "infra-cloud-security-drift-mcp",
                        "version": __version__,
                    },
                }
                return self._ok(msg_id, result)

            if method == "ping":
                return self._ok(msg_id, {})

            if method == "tools/list":
                return self._ok(msg_id, {"tools": _tool_definitions()})

            if method == "tools/call":
                name = params.get("name")
                args = params.get("arguments") or {}
                payload = self._call_tool(str(name or ""), args)
                return self._ok(
                    msg_id,
                    {
                        "content": [{"type": "text", "text": json.dumps(payload, indent=2)}],
                        "structuredContent": payload,
                        "isError": False,
                    },
                )

            if method == "resources/list":
                return self._ok(msg_id, {"resources": _resource_definitions()})

            if method == "resources/read":
                uri = str(params.get("uri") or "")
                text = self._read_resource(uri)
                return self._ok(
                    msg_id,
                    {
                        "contents": [
                            {
                                "uri": uri,
                                "mimeType": "application/json",
                                "text": text,
                            }
                        ]
                    },
                )

            return self._error(msg_id, -32601, f"Method not found: {method}")

        except Exception as exc:  # noqa: BLE001
            if method == "tools/call":
                return self._ok(
                    msg_id,
                    {
                        "content": [{"type": "text", "text": f"Error: {exc}"}],
                        "isError": True,
                    },
                )
            return self._error(msg_id, -32602, str(exc))

    def _call_tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        if name == "audit_workspace":
            target = self._resolve_target(args.get("path"))
            raw_domains = args.get("domains")
            domains = [Domain.from_str(str(d)) for d in raw_domains] if raw_domains else None
            return self.scanner.scan(target, domains=domains).to_dict()

        if name == "audit_iam":
            target = self._resolve_target(args.get("path"))
            return self.scanner.scan(target, domains=[Domain.IAM]).to_dict()

        if name == "audit_docker":
            target = self._resolve_target(args.get("path"))
            return self.scanner.scan(target, domains=[Domain.DOCKER]).to_dict()

        if name == "audit_kubernetes":
            target = self._resolve_target(args.get("path"))
            return self.scanner.scan(target, domains=[Domain.KUBERNETES]).to_dict()

        if name == "detect_security_drift":
            target = self._resolve_target(args.get("path"))
            block_on = Severity.from_str(str(args.get("block_on") or "HIGH"))
            summary = self.scanner.scan(target)
            return self.tracker.compare_drift(summary, block_on_severity=block_on).to_dict()

        if name == "evaluate_approval_gate":
            target = self._resolve_target(args.get("path"))
            block_on = Severity.from_str(str(args.get("block_on") or "HIGH"))
            summary = self.scanner.scan(target)
            report = self.tracker.compare_drift(summary, block_on_severity=block_on)
            return {
                "baseline_exists": report.baseline_exists,
                "baseline_id": report.baseline_id,
                "scanned_at": report.scanned_at,
                "gate": report.gate.to_dict(),
            }

        if name == "list_approval_exceptions":
            include_inactive = bool(args.get("include_inactive", True))
            log_limit = int(args.get("log_limit", 20))
            records = self.store.list_approvals()
            if not include_inactive:
                records = [r for r in records if r.is_active()]
            return {
                "approvals": [
                    {**r.to_dict(), "active": r.is_active(), "expired": r.is_expired()}
                    for r in records
                ],
                "audit_log": self.store.get_audit_log(limit=log_limit),
            }

        raise ValueError(f"Unknown tool: {name}")

    def _read_resource(self, uri: str) -> str:
        if uri == "drift://baseline/current":
            baseline = self.store.get_baseline()
            return json.dumps(baseline.to_dict() if baseline else None, indent=2)
        if uri == "drift://approvals/active":
            active = [r.to_dict() for r in self.store.list_approvals() if r.is_active()]
            return json.dumps(active, indent=2)
        if uri == "drift://audit-log/recent":
            return json.dumps(self.store.get_audit_log(limit=50), indent=2)
        raise ValueError(f"Unknown resource URI: {uri}")

    @staticmethod
    def _ok(msg_id: Any, result: dict[str, Any]) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": msg_id, "result": result}

    @staticmethod
    def _error(msg_id: Any, code: int, message: str) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": code, "message": message}}

    def serve_streams(self, stdin_bin: BinaryIO, stdout_bin: BinaryIO) -> None:
        """Serve MCP over binary stdio supporting both Content-Length and JSONL framing."""
        while True:
            first_line = stdin_bin.readline()
            if not first_line:
                break
            stripped = first_line.strip()
            if not stripped:
                continue

            use_content_length = False
            if stripped.lower().startswith(b"content-length:"):
                use_content_length = True
                headers: dict[str, str] = {}
                line = stripped.decode("utf-8", errors="replace")
                key, val = line.split(":", 1)
                headers[key.strip().lower()] = val.strip()
                while True:
                    hdr_line = stdin_bin.readline()
                    if not hdr_line or hdr_line in (b"\r\n", b"\n"):
                        break
                    decoded = hdr_line.decode("utf-8", errors="replace").strip()
                    if ":" in decoded:
                        hk, hv = decoded.split(":", 1)
                        headers[hk.strip().lower()] = hv.strip()
                length = int(headers["content-length"])
                body = stdin_bin.read(length)
                if not body:
                    break
            else:
                body = stripped

            try:
                msg = json.loads(body.decode("utf-8"))
                response = self.handle_message(msg)
            except json.JSONDecodeError as exc:
                response = self._error(None, -32700, f"Parse error: {exc}")

            if response is not None:
                encoded = json.dumps(response).encode("utf-8")
                if use_content_length:
                    frame = f"Content-Length: {len(encoded)}\r\n\r\n".encode("ascii") + encoded
                    stdout_bin.write(frame)
                else:
                    stdout_bin.write(encoded + b"\n")
                stdout_bin.flush()

    def serve_stdio(self) -> None:
        """Run the MCP server on process stdin/stdout."""
        self.serve_streams(sys.stdin.buffer, sys.stdout.buffer)
