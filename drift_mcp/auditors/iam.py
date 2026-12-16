"""Read-only IAM policy, trust policy, and role bundle security auditor."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from drift_mcp.auditors.base import BaseAuditor, as_list, relative_posix_path
from drift_mcp.models import Domain, Finding, Severity
from drift_mcp.yaml_lite import load_yaml_documents

SENSITIVE_IAM_ACTIONS = {
    "iam:passrole",
    "iam:createaccesskey",
    "iam:attachrolepolicy",
    "iam:attachuserpolicy",
    "iam:putrolepolicy",
    "iam:putuserpolicy",
    "iam:updateassumerolepolicy",
    "sts:assumerole",
    "kms:decrypt",
}

ADMIN_MANAGED_POLICIES = (
    "administratoraccess",
    "poweruseraccess",
    "iamfullaccess",
)


def _extract_policy_documents(data: Any) -> list[tuple[str, dict[str, Any]]]:
    """Extract (resource_label, policy_doc) pairs from IAM JSON/YAML structures."""
    docs: list[tuple[str, dict[str, Any]]] = []
    if not isinstance(data, dict):
        return docs

    if "Statement" in data:
        label = str(data.get("Id") or data.get("PolicyName") or "policy")
        docs.append((label, data))

    for key in ("PolicyDocument", "AssumeRolePolicyDocument", "trustPolicy", "policyDocument"):
        nested = data.get(key)
        if isinstance(nested, dict) and "Statement" in nested:
            role_name = str(data.get("RoleName") or data.get("UserName") or data.get("PolicyName") or "iam")
            docs.append((f"{role_name}:{key}", nested))

    for inline_key in ("Policies", "InlinePolicies", "policies"):
        inline = data.get(inline_key)
        if isinstance(inline, list):
            role_name = str(data.get("RoleName") or data.get("UserName") or "iam")
            for idx, entry in enumerate(inline):
                if isinstance(entry, dict):
                    p_name = str(entry.get("PolicyName") or entry.get("name") or f"inline-{idx}")
                    p_doc = entry.get("PolicyDocument") or entry.get("document") or entry
                    if isinstance(p_doc, dict) and "Statement" in p_doc:
                        docs.append((f"{role_name}:{p_name}", p_doc))
    return docs


def _is_wildcard_principal(principal: Any) -> bool:
    """Return True if an IAM Principal grants access to '*' or AWS '*'."""
    if principal == "*":
        return True
    if isinstance(principal, dict):
        for val in principal.values():
            for item in as_list(val):
                if str(item).strip() == "*":
                    return True
    return False


def _action_matches_wildcard_service(action: str) -> bool:
    """Return True for '*' or '<service>:*'."""
    norm = action.strip().lower()
    return norm == "*" or norm.endswith(":*")


class IamAuditor(BaseAuditor):
    """Audits AWS/Cloud IAM JSON & YAML policies, trust policies, and role bundles."""

    domain = Domain.IAM

    def can_audit(self, file_path: Path, content: str) -> bool:
        suffix = file_path.suffix.lower()
        if suffix not in (".json", ".yaml", ".yml"):
            return False
        lowered_name = file_path.name.lower()
        if any(tok in lowered_name for tok in ("iam", "policy", "role", "trust", "acl")):
            return '"Statement"' in content or "Statement:" in content or "ManagedPolicyArns" in content
        return '"Statement"' in content and ('"Effect"' in content or '"Action"' in content)

    def audit_file(self, file_path: Path, content: str, workspace_root: Path) -> list[Finding]:
        rel_path = relative_posix_path(file_path, workspace_root)
        parsed_docs: list[Any] = []
        if file_path.suffix.lower() == ".json":
            try:
                parsed_docs = [json.loads(content)]
            except json.JSONDecodeError:
                return []
        else:
            parsed_docs = load_yaml_documents(content)

        findings: list[Finding] = []
        for doc in parsed_docs:
            if not isinstance(doc, dict):
                continue
            findings.extend(self._audit_attached_policies(doc, rel_path))
            for policy_label, policy_doc in _extract_policy_documents(doc):
                findings.extend(self._audit_policy_document(policy_label, policy_doc, rel_path))
        return findings

    def _audit_attached_policies(self, doc: dict[str, Any], rel_path: str) -> list[Finding]:
        findings: list[Finding] = []
        role_name = str(doc.get("RoleName") or doc.get("UserName") or "principal")
        for key in ("ManagedPolicyArns", "managedPolicyArns", "attachedPolicies"):
            arns = as_list(doc.get(key))
            for arn in arns:
                arn_str = str(arn)
                lowered = arn_str.lower()
                if any(admin in lowered for admin in ADMIN_MANAGED_POLICIES):
                    findings.append(
                        Finding(
                            rule_id="IAM-006",
                            domain=Domain.IAM,
                            severity=Severity.HIGH,
                            title="Over-privileged managed policy attached",
                            description=f"Principal '{role_name}' attaches broad managed policy '{arn_str}'.",
                            file_path=rel_path,
                            resource=f"{role_name}:{arn_str}",
                            remediation="Replace broad AWS managed policies with scoped least-privilege customer-managed policies.",
                            metadata={"managed_policy_arn": arn_str},
                        )
                    )
        return findings

    def _audit_policy_document(
        self,
        policy_label: str,
        policy_doc: dict[str, Any],
        rel_path: str,
    ) -> list[Finding]:
        findings: list[Finding] = []
        statements = as_list(policy_doc.get("Statement"))
        for idx, stmt in enumerate(statements):
            if not isinstance(stmt, dict):
                continue
            effect = str(stmt.get("Effect", "")).strip().lower()
            if effect != "allow":
                continue

            sid = str(stmt.get("Sid") or f"stmt-{idx}")
            resource_id = f"{policy_label}/{sid}"
            actions = [str(a).strip() for a in as_list(stmt.get("Action"))]
            resources = [str(r).strip() for r in as_list(stmt.get("Resource"))]
            has_condition = isinstance(stmt.get("Condition"), dict) and bool(stmt.get("Condition"))

            # IAM-001: Full wildcard Action '*' and Resource '*'
            if "*" in actions and "*" in resources:
                findings.append(
                    Finding(
                        rule_id="IAM-001",
                        domain=Domain.IAM,
                        severity=Severity.CRITICAL,
                        title="Unrestricted wildcard IAM permissions (* on *)",
                        description=f"Statement '{sid}' grants Action '*' on Resource '*' with Effect Allow.",
                        file_path=rel_path,
                        resource=resource_id,
                        remediation="Restrict Action to specific API operations and scope Resource to exact ARNs.",
                    )
                )
            elif any(_action_matches_wildcard_service(a) for a in actions) and "*" in resources:
                findings.append(
                    Finding(
                        rule_id="IAM-002",
                        domain=Domain.IAM,
                        severity=Severity.HIGH,
                        title="Service wildcard Action on wildcard Resource",
                        description=f"Statement '{sid}' grants wildcard actions {actions} on Resource '*'.",
                        file_path=rel_path,
                        resource=resource_id,
                        remediation="Replace service:* wildcards with explicit least-privilege actions and resource ARNs.",
                    )
                )

            # IAM-003: Wildcard Principal without Condition
            if _is_wildcard_principal(stmt.get("Principal")) and not has_condition:
                findings.append(
                    Finding(
                        rule_id="IAM-003",
                        domain=Domain.IAM,
                        severity=Severity.CRITICAL,
                        title="Unconditioned wildcard Principal in policy",
                        description=f"Statement '{sid}' allows Principal '*' without any Condition constraint.",
                        file_path=rel_path,
                        resource=resource_id,
                        remediation="Restrict Principal to explicit AWS account/role ARNs or enforce strict Condition keys (e.g., aws:SourceArn, aws:PrincipalOrgID).",
                    )
                )

            # IAM-004: NotAction / NotResource with Allow
            if ("NotAction" in stmt or "NotResource" in stmt) and not has_condition:
                findings.append(
                    Finding(
                        rule_id="IAM-004",
                        domain=Domain.IAM,
                        severity=Severity.HIGH,
                        title="Allow statement uses NotAction or NotResource",
                        description=f"Statement '{sid}' uses Allow with NotAction/NotResource, risking unintended privilege expansion as new AWS actions are added.",
                        file_path=rel_path,
                        resource=resource_id,
                        remediation="Use explicit Allow Action/Resource lists or pair with Deny guardrails.",
                    )
                )

            # IAM-005: Sensitive escalation/assume actions without Condition
            matched_sensitive = sorted(
                a for a in actions if a.lower() in SENSITIVE_IAM_ACTIONS
            )
            if matched_sensitive and not has_condition:
                findings.append(
                    Finding(
                        rule_id="IAM-005",
                        domain=Domain.IAM,
                        severity=Severity.MEDIUM,
                        title="Sensitive IAM action lacks Condition guardrail",
                        description=f"Statement '{sid}' permits {', '.join(matched_sensitive)} without a Condition block.",
                        file_path=rel_path,
                        resource=resource_id,
                        remediation="Add Condition keys such as aws:MultiFactorAuthPresent, sts:ExternalId, or iam:PassedToService.",
                        metadata={"sensitive_actions": matched_sensitive},
                    )
                )

        return findings
