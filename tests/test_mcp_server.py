"""End-to-end JSON-RPC 2.0 tests for the read-only MCP stdio server."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from pathlib import Path

from drift_mcp.mcp_server import ReadOnlyDriftMcpServer


class TestReadOnlyMcpServer(unittest.TestCase):
    def setUp(self) -> None:
        self.repo_root = Path(__file__).resolve().parents[1]
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.state_file = Path(self.tmp_dir.name) / "state.json"
        self.server = ReadOnlyDriftMcpServer(
            workspace_root=self.repo_root / "examples",
            state_file=self.state_file,
        )

    def tearDown(self) -> None:
        self.tmp_dir.cleanup()

    def test_initialize_tools_and_resources_jsonl(self) -> None:
        requests = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "audit_workspace", "arguments": {"path": "insecure"}},
            },
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "evaluate_approval_gate", "arguments": {"path": "insecure"}},
            },
            {"jsonrpc": "2.0", "id": 5, "method": "resources/list"},
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "resources/read",
                "params": {"uri": "drift://approvals/active"},
            },
        ]
        stdin_data = "".join(json.dumps(r) + "\n" for r in requests).encode("utf-8")
        stdin_buf = io.BytesIO(stdin_data)
        stdout_buf = io.BytesIO()

        self.server.serve_streams(stdin_buf, stdout_buf)
        lines = stdout_buf.getvalue().decode("utf-8").strip().splitlines()
        # Notification (no id) produces no response -> 6 responses
        self.assertEqual(len(lines), 6)

        init_resp = json.loads(lines[0])
        self.assertEqual(init_resp["result"]["serverInfo"]["name"], "infra-cloud-security-drift-mcp")

        tools_resp = json.loads(lines[1])
        tool_names = {t["name"] for t in tools_resp["result"]["tools"]}
        self.assertIn("audit_workspace", tool_names)
        self.assertIn("detect_security_drift", tool_names)
        self.assertIn("evaluate_approval_gate", tool_names)

        audit_resp = json.loads(lines[2])
        self.assertFalse(audit_resp["result"]["isError"])
        structured = audit_resp["result"]["structuredContent"]
        self.assertGreater(structured["finding_count"], 0)

        gate_resp = json.loads(lines[3])
        self.assertFalse(gate_resp["result"]["structuredContent"]["gate"]["passed"])

        res_list = json.loads(lines[4])
        self.assertEqual(len(res_list["result"]["resources"]), 3)

        res_read = json.loads(lines[5])
        self.assertEqual(json.loads(res_read["result"]["contents"][0]["text"]), [])

    def test_content_length_framing_and_unknown_tool(self) -> None:
        req = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 99,
                "method": "tools/call",
                "params": {"name": "nonexistent_tool", "arguments": {}},
            }
        ).encode("utf-8")
        framed = f"Content-Length: {len(req)}\r\n\r\n".encode("ascii") + req
        out_buf = io.BytesIO()
        self.server.serve_streams(io.BytesIO(framed), out_buf)

        raw_out = out_buf.getvalue().decode("utf-8")
        self.assertTrue(raw_out.startswith("Content-Length: "))
        _, body = raw_out.split("\r\n\r\n", 1)
        payload = json.loads(body)
        self.assertTrue(payload["result"]["isError"])


if __name__ == "__main__":
    unittest.main()
