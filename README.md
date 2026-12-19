# Infra & Cloud Security Drift-Tracker MCP (`infra-cloud-security-drift-mcp`)

[![CI](https://github.com/nazaa-arch/infra-cloud-security-drift-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/nazaa-arch/infra-cloud-security-drift-mcp/actions/workflows/ci.yml) ![Update](https://img.shields.io/badge/label-update%20%7C%202026--12--19-2ea44f) ![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)

A **strictly read-only Model Context Protocol (MCP) server and CLI** inspired by the AWS Security Architect Agent (SA3) pattern. It audits **IAM**, **Docker**, and **Kubernetes** configurations inside coding IDEs and CI pipelines, tracks **cross-session security drift** against a cryptographic baseline snapshot, and enforces **human-authorized approval gates** before unapproved drift can be promoted or deployed.

---

## Key Features

- **Zero-Dependency Python Core (`drift_mcp/`)**: Built exclusively on the Python 3.10+ standard library (including a built-in multi-document YAML subset parser and JSON-RPC 2.0 MCP stdio server) so it runs immediately with zero `pip install` steps.
- **Strictly Read-Only Auditors**:
  - **IAM (`IAM-001`..`IAM-006`)**: Detects `*` on `*` wildcard grants, service wildcards on `*`, unconditioned `Principal: "*"` trust policies, `NotAction`/`NotResource` Allow statements, unconditioned sensitive actions (`iam:PassRole`, `sts:AssumeRole`, `iam:CreateAccessKey`), and broad managed admin policies (`AdministratorAccess`).
  - **Docker & Compose (`DOC-001`..`DOC-007`)**: Detects containers running as `root`, unpinned `:latest`/untagged base images, hardcoded secrets in `ENV`/`ARG`/`environment`, remote `ADD` URLs and `curl | sh` pipes, `privileged: true`, dangerous `cap_add` (`SYS_ADMIN`, `ALL`), `network_mode: host`, `/var/run/docker.sock` host mounts, and sensitive exposed ports (`22`, `2375`, `3389`).
  - **Kubernetes (`K8S-001`..`K8S-008`)**: Detects `privileged: true`, missing `allowPrivilegeEscalation: false`, missing `runAsNonRoot: true` or `runAsUser: 0`, `hostNetwork`/`hostPID`/`hostIPC`, dangerous Linux capabilities, missing CPU/memory limits, unpinned images, `hostPath` mounts, `automountServiceAccountToken: true`, and wildcard RBAC / `cluster-admin` bindings.
- **Cross-Session Security Drift Tracker**:
  - Computes deterministic SHA-256 finding fingerprints (`rule_id|domain|file_path|resource`) and config file hashes.
  - Compares current workspace state against the stored baseline snapshot to classify `new_drifts`, `resolved_drifts`, `unchanged_findings`, and modified/added/removed files.
- **Approval Gates & Immutable Audit Ledger**:
  - Unapproved drifts at or above the blocking severity threshold (default: `HIGH`) cause `gate` and `baseline promote` to fail with exit code `2`.
  - Human reviewers can grant time-bounded, ticket-linked exception waivers (`approve`) or revoke them (`revoke`); expired waivers automatically re-open the drift.
  - Every baseline initialization, promotion, approval, and revocation is recorded in an append-only ledger inside `.drift-mcp/state.json`.
- **TypeScript + Next.js Starter (`src/`)**:
  - Includes a TypeScript MCP stdio bridge (`src/mcp/server.ts`), a mirrored TypeScript drift-gate engine (`src/lib/drift-engine.ts`), and a Next.js App Router dashboard (`src/app/page.tsx`).

---

## Architecture

```text
+---------------------------+        JSON-RPC 2.0 (stdio)        +-------------------------------+
| IDE / Agent / CI Client   | <--------------------------------> | ReadOnlyDriftMcpServer        |
| (Cursor, Claude, AGY, CI) |  Content-Length or JSONL framing   | (drift_mcp/mcp_server.py)     |
+---------------------------+                                    +---------------+---------------+
                                                                                 |
                 +---------------------------------------------------------------+
                 v                                                               v
+-----------------------------------+                           +---------------------------------+
| WorkspaceScanner (read-only)      |                           | DriftTracker & DriftStore       |
| - IamAuditor       (IAM-001..006) |                           | - BaselineSnapshot              |
| - DockerAuditor    (DOC-001..007) |                           | - ApprovalRecord (TTL + revoke) |
| - KubernetesAuditor(K8S-001..008) |                           | - GateResult (pass / block)     |
+-----------------------------------+                           | - Append-only audit_log         |
                                                                +---------------------------------+
```

### MCP Tools Exposed (Read-Only)

| Tool | Purpose |
| --- | --- |
| `audit_workspace` | Run read-only audit across IAM, Docker, and Kubernetes configs |
| `audit_iam` | Audit IAM policies, trust policies, and role bundles |
| `audit_docker` | Audit `Dockerfile*` and `docker-compose*.yml` files |
| `audit_kubernetes` | Audit Kubernetes workloads and RBAC manifests |
| `detect_security_drift` | Diff current findings & file hashes against stored baseline |
| `evaluate_approval_gate` | Return pass/block status for unapproved drifts above threshold |
| `list_approval_exceptions` | Inspect active/expired/revoked waivers and recent audit log |

### MCP Resources Exposed

- `drift://baseline/current`
- `drift://approvals/active`
- `drift://audit-log/recent`

---

## Installation & Quick Start

### 1. Python (Zero External Dependencies)

Requires Python 3.10+. Run directly from the repository root:

```bash
# Audit insecure example configs
python -m drift_mcp audit examples/insecure

# Audit hardened example configs
python -m drift_mcp audit examples/secure --fail-on HIGH
```

Optional editable install (exposes the `drift-mcp` console script):

```bash
pip install -e .
```

### 2. Cross-Session Drift & Approval Gate Workflow

```bash
# 1. Initialize baseline on known-good configs
python -m drift_mcp baseline init examples/secure --approver "alice@acme.io" --note "Initial prod baseline"

# 2. Check drift (passes gate with 0 drifts)
python -m drift_mcp gate examples/secure

# 3. Copy an insecure manifest or scan an unapproved directory against a shared state file
python -m drift_mcp --state-file .drift-mcp/demo-state.json baseline init examples/secure
python -m drift_mcp --state-file .drift-mcp/demo-state.json drift examples/insecure

# 4. Evaluate the approval gate (exits 2 because unapproved HIGH/CRITICAL drifts exist)
python -m drift_mcp --state-file .drift-mcp/demo-state.json gate examples/insecure --block-on HIGH

# 5. Approve a specific finding fingerprint with ticket & TTL
python -m drift_mcp --state-file .drift-mcp/demo-state.json approve <FINGERPRINT> \
  --approver "sec-lead@acme.io" \
  --reason "Temporary migration exception" \
  --ticket "SEC-1042" \
  --expires-days 14

# 6. Revoke an approval when remediation lands
python -m drift_mcp --state-file .drift-mcp/demo-state.json revoke <APPROVAL_ID> \
  --actor "sec-lead@acme.io" \
  --reason "Fixed least-privilege policy"
```

### 3. Run the Read-Only MCP Server (IDE Integration)

```bash
python -m drift_mcp mcp --workspace .
```

Example MCP client configuration (`mcp_config.json`):

```json
{
  "mcpServers": {
    "infra-security-drift": {
      "command": "python",
      "args": ["-m", "drift_mcp", "mcp", "--workspace", "/path/to/your/infra-repo"]
    }
  }
}
```

### 4. TypeScript MCP Bridge & Next.js Dashboard Starter

```bash
npm install
npm run typecheck
npm run dev       # Starts Next.js Drift-Tracker UI on http://localhost:3000
npm run mcp       # Starts TypeScript MCP stdio bridge
```

---

## Running Tests

```bash
python -m unittest discover -s tests -v
```

---

## License

MIT License — Copyright (c) 2026 Muhammad Naza Firmansyah. See [LICENSE](LICENSE).
