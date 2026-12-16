import {
  ApprovalRecord,
  BaselineSnapshot,
  DriftReport,
  Finding,
  GateEvaluation,
  Severity,
} from "./types";

const SEVERITY_RANK: Record<Severity, number> = {
  CRITICAL: 5,
  HIGH: 4,
  MEDIUM: 3,
  LOW: 2,
  INFO: 1,
};

export function isApprovalActive(
  record: ApprovalRecord,
  now: Date = new Date()
): boolean {
  if (record.status !== "APPROVED") {
    return false;
  }
  if (record.expiresAt) {
    return now.getTime() < new Date(record.expiresAt).getTime();
  }
  return true;
}

export function isApprovalExpired(
  record: ApprovalRecord,
  now: Date = new Date()
): boolean {
  if (!record.expiresAt) {
    return false;
  }
  return now.getTime() >= new Date(record.expiresAt).getTime();
}

export function evaluateSecurityDrift(
  currentFindings: Finding[],
  baseline: BaselineSnapshot | null,
  approvals: ApprovalRecord[],
  blockOnSeverity: Severity = "HIGH",
  now: Date = new Date()
): DriftReport {
  const activeApprovals = new Map<string, ApprovalRecord>();
  const expiredApprovals: ApprovalRecord[] = [];

  for (const record of approvals) {
    if (isApprovalActive(record, now)) {
      activeApprovals.set(record.fingerprint, record);
    } else if (record.status === "APPROVED" && isApprovalExpired(record, now)) {
      expiredApprovals.push(record);
    }
  }

  const baselineMap = new Map<string, Finding>(
    (baseline?.findings ?? []).map((item) => [item.fingerprint, item])
  );
  const currentMap = new Map<string, Finding>(
    currentFindings.map((item) => [item.fingerprint, item])
  );

  const newDrifts: Finding[] = [];
  const unchangedFindings: Finding[] = [];
  const resolvedDrifts: Finding[] = [];

  for (const finding of currentFindings) {
    if (!baseline || !baselineMap.has(finding.fingerprint)) {
      newDrifts.push(finding);
    } else {
      unchangedFindings.push(finding);
    }
  }

  if (baseline) {
    for (const baseFinding of baseline.findings) {
      if (!currentMap.has(baseFinding.fingerprint)) {
        resolvedDrifts.push(baseFinding);
      }
    }
  }

  const approvedExceptions: Array<Finding & { approval: ApprovalRecord }> = [];
  const unapprovedDrifts: Finding[] = [];
  const blockingFindings: Finding[] = [];

  for (const drift of newDrifts) {
    const active = activeApprovals.get(drift.fingerprint);
    if (active) {
      approvedExceptions.push({ ...drift, approval: active });
    } else {
      unapprovedDrifts.push(drift);
      if (SEVERITY_RANK[drift.severity] >= SEVERITY_RANK[blockOnSeverity]) {
        blockingFindings.push(drift);
      }
    }
  }

  const reasons: string[] = [];
  if (!baseline) {
    reasons.push(
      "No baseline snapshot initialized; all findings are evaluated as unbaselined drift."
    );
  }
  if (blockingFindings.length > 0) {
    reasons.push(
      `${blockingFindings.length} unapproved drift finding(s) meet or exceed ${blockOnSeverity}.`
    );
  } else {
    reasons.push(
      `Gate passed: 0 blocking unapproved findings >= ${blockOnSeverity}.`
    );
  }

  const gate: GateEvaluation = {
    passed: blockingFindings.length === 0,
    blockOnSeverity,
    blockingFindings,
    approvedFindings: approvedExceptions,
    reasons,
  };

  return {
    baselineExists: baseline !== null,
    baselineId: baseline?.snapshotId ?? null,
    scannedAt: now.toISOString(),
    newDrifts,
    resolvedDrifts,
    unchangedFindings,
    approvedExceptions,
    unapprovedDrifts,
    expiredApprovals,
    gate,
  };
}
