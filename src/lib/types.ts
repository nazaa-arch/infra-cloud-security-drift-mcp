export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";

export type AuditDomain = "iam" | "docker" | "kubernetes";

export interface Finding {
  fingerprint: string;
  ruleId: string;
  domain: AuditDomain;
  severity: Severity;
  title: string;
  description: string;
  filePath: string;
  resource: string;
  remediation: string;
  line?: number;
}

export interface ApprovalRecord {
  approvalId: string;
  fingerprint: string;
  ruleId: string;
  resource: string;
  approver: string;
  reason: string;
  ticketId?: string;
  createdAt: string;
  expiresAt?: string;
  status: "APPROVED" | "REVOKED";
}

export interface BaselineSnapshot {
  snapshotId: string;
  createdAt: string;
  workspaceRoot: string;
  findings: Finding[];
  configHashes: Record<string, string>;
  approvedBy: string;
}

export interface GateEvaluation {
  passed: boolean;
  blockOnSeverity: Severity;
  blockingFindings: Finding[];
  approvedFindings: Array<Finding & { approval: ApprovalRecord }>;
  reasons: string[];
}

export interface DriftReport {
  baselineExists: boolean;
  baselineId: string | null;
  scannedAt: string;
  newDrifts: Finding[];
  resolvedDrifts: Finding[];
  unchangedFindings: Finding[];
  approvedExceptions: Array<Finding & { approval: ApprovalRecord }>;
  unapprovedDrifts: Finding[];
  expiredApprovals: ApprovalRecord[];
  gate: GateEvaluation;
}
