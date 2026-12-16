"use client";

import React, { useMemo, useState } from "react";
import { evaluateSecurityDrift } from "@/lib/drift-engine";
import type { ApprovalRecord, BaselineSnapshot, Finding, Severity } from "@/lib/types";

const SAMPLE_BASELINE: BaselineSnapshot = {
  snapshotId: "base-4a9c2e110b",
  createdAt: "2026-12-16T10:00:00Z",
  workspaceRoot: "/workspace/prod-infra",
  approvedBy: "sec-arch@company.io",
  configHashes: {
    "iam/app-role.json": "98ab12cd34ef5601",
    "docker/Dockerfile": "12cd34ef56ab7890",
    "k8s/api-deployment.yaml": "77ef88aa11bc2233",
  },
  findings: [
    {
      fingerprint: "a1b2c3d4e5f60001",
      ruleId: "DOC-002",
      domain: "docker",
      severity: "MEDIUM",
      title: "Unpinned container base image",
      description: "Base image python:3.13-slim omits SHA-256 digest.",
      filePath: "docker/Dockerfile",
      resource: "FROM:python:3.13-slim",
      remediation: "Pin base image with @sha256 digest.",
    },
  ],
};

const SAMPLE_CURRENT_FINDINGS: Finding[] = [
  ...SAMPLE_BASELINE.findings,
  {
    fingerprint: "f9e8d7c6b5a40002",
    ruleId: "IAM-001",
    domain: "iam",
    severity: "CRITICAL",
    title: "Unrestricted wildcard IAM permissions (* on *)",
    description: "Statement 'AdminEmergency' grants Action '*' on Resource '*' with Effect Allow.",
    filePath: "iam/app-role.json",
    resource: "app-role/AdminEmergency",
    remediation: "Scope Action and Resource to least-privilege ARNs.",
  },
  {
    fingerprint: "c4d5e6f7a8b90003",
    ruleId: "K8S-001",
    domain: "kubernetes",
    severity: "CRITICAL",
    title: "Privileged Kubernetes container",
    description: "Container 'sidecar-agent' runs with privileged: true.",
    filePath: "k8s/api-deployment.yaml",
    resource: "Deployment/prod/api/container:sidecar-agent/privileged",
    remediation: "Remove privileged: true and enable allowPrivilegeEscalation: false.",
  },
];

export default function DriftTrackerDashboard() {
  const [blockOn, setBlockOn] = useState<Severity>("HIGH");
  const [approvals, setApprovals] = useState<ApprovalRecord[]>([]);
  const [approver, setApprover] = useState("sec-lead@company.io");
  const [reason, setReason] = useState("Temporary break-glass window tracked in SEC-412");

  const report = useMemo(
    () =>
      evaluateSecurityDrift(
        SAMPLE_CURRENT_FINDINGS,
        SAMPLE_BASELINE,
        approvals,
        blockOn
      ),
    [approvals, blockOn]
  );

  const handleApprove = (finding: Finding) => {
    if (!approver.trim() || !reason.trim()) return;
    const record: ApprovalRecord = {
      approvalId: `apr-${Math.random().toString(16).slice(2, 10)}`,
      fingerprint: finding.fingerprint,
      ruleId: finding.ruleId,
      resource: finding.resource,
      approver: approver.trim(),
      reason: reason.trim(),
      ticketId: "SEC-412",
      createdAt: new Date().toISOString(),
      status: "APPROVED",
    };
    setApprovals((prev) => [...prev, record]);
  };

  const handleRevoke = (approvalId: string) => {
    setApprovals((prev) =>
      prev.map((item) =>
        item.approvalId === approvalId ? { ...item, status: "REVOKED" } : item
      )
    );
  };

  return (
    <main
      style={{
        fontFamily: "system-ui, -apple-system, sans-serif",
        maxWidth: 1040,
        margin: "0 auto",
        padding: "2rem 1.5rem",
        color: "#0f172a",
      }}
    >
      <header style={{ marginBottom: "1.5rem" }}>
        <p style={{ fontSize: 12, fontWeight: 700, letterSpacing: "0.08em", color: "#475569" }}>
          READ-ONLY MCP SECURITY ARCHITECT
        </p>
        <h1 style={{ fontSize: "1.75rem", margin: "0.25rem 0" }}>
          Infra &amp; Cloud Security Drift-Tracker
        </h1>
        <p style={{ color: "#475569", margin: 0 }}>
          Cross-session IAM, Docker, and Kubernetes drift detection with human-authorized approval gates.
        </p>
      </header>

      <section
        style={{
          display: "grid",
          gridTemplateColumns: "repeat(auto-fit, minmax(200px, 1fr))",
          gap: "1rem",
          marginBottom: "1.5rem",
        }}
      >
        <div style={{ padding: "1rem", borderRadius: 8, border: "1px solid #cbd5e1" }}>
          <div style={{ fontSize: 12, color: "#64748b" }}>Approval Gate</div>
          <div
            style={{
              fontSize: "1.25rem",
              fontWeight: 700,
              color: report.gate.passed ? "#15803d" : "#b91c1c",
            }}
          >
            {report.gate.passed ? "PASSED" : "BLOCKED"}
          </div>
        </div>
        <div style={{ padding: "1rem", borderRadius: 8, border: "1px solid #cbd5e1" }}>
          <div style={{ fontSize: 12, color: "#64748b" }}>New Drifts</div>
          <div style={{ fontSize: "1.25rem", fontWeight: 700 }}>{report.newDrifts.length}</div>
        </div>
        <div style={{ padding: "1rem", borderRadius: 8, border: "1px solid #cbd5e1" }}>
          <div style={{ fontSize: 12, color: "#64748b" }}>Unapproved</div>
          <div style={{ fontSize: "1.25rem", fontWeight: 700 }}>{report.unapprovedDrifts.length}</div>
        </div>
        <div style={{ padding: "1rem", borderRadius: 8, border: "1px solid #cbd5e1" }}>
          <div style={{ fontSize: 12, color: "#64748b" }}>Gate Threshold</div>
          <select
            aria-label="Blocking severity threshold"
            value={blockOn}
            onChange={(e) => setBlockOn(e.target.value as Severity)}
            style={{ marginTop: 4, padding: "4px 8px", borderRadius: 4 }}
          >
            <option value="CRITICAL">CRITICAL</option>
            <option value="HIGH">HIGH</option>
            <option value="MEDIUM">MEDIUM</option>
            <option value="LOW">LOW</option>
          </select>
        </div>
      </section>

      <section style={{ marginBottom: "1.5rem", padding: "1rem", background: "#f8fafc", borderRadius: 8 }}>
        <h2 style={{ fontSize: "1rem", marginTop: 0 }}>Approval Gate Sign-Off Context</h2>
        <div style={{ display: "flex", gap: "0.75rem", flexWrap: "wrap" }}>
          <input
            aria-label="Approver identity"
            value={approver}
            onChange={(e) => setApprover(e.target.value)}
            placeholder="Approver email"
            style={{ padding: "6px 10px", flex: "1 1 200px" }}
          />
          <input
            aria-label="Approval justification"
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            placeholder="Justification / ticket reference"
            style={{ padding: "6px 10px", flex: "2 1 320px" }}
          />
        </div>
      </section>

      <section>
        <h2 style={{ fontSize: "1.125rem" }}>Detected Cross-Session Drifts</h2>
        <div style={{ display: "grid", gap: "0.75rem" }}>
          {report.newDrifts.map((drift) => {
            const approved = report.approvedExceptions.find(
              (item) => item.fingerprint === drift.fingerprint
            );
            return (
              <article
                key={drift.fingerprint}
                style={{
                  padding: "1rem",
                  borderRadius: 8,
                  border: "1px solid #cbd5e1",
                  background: approved ? "#f0fdf4" : "#fff",
                }}
              >
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                  <strong>
                    [{drift.severity}] {drift.ruleId} &middot; {drift.title}
                  </strong>
                  {approved ? (
                    <button
                      type="button"
                      onClick={() => handleRevoke(approved.approval.approvalId)}
                      style={{ padding: "4px 10px", cursor: "pointer" }}
                    >
                      Revoke Waiver
                    </button>
                  ) : (
                    <button
                      type="button"
                      onClick={() => handleApprove(drift)}
                      style={{ padding: "4px 10px", cursor: "pointer" }}
                    >
                      Approve Exception
                    </button>
                  )}
                </div>
                <p style={{ margin: "0.4rem 0", fontSize: 14, color: "#334155" }}>
                  {drift.description}
                </p>
                <div style={{ fontSize: 12, color: "#64748b" }}>
                  File: <code>{drift.filePath}</code> | Resource: <code>{drift.resource}</code> |
                  Fingerprint: <code>{drift.fingerprint}</code>
                </div>
              </article>
            );
          })}
        </div>
      </section>
    </main>
  );
}
