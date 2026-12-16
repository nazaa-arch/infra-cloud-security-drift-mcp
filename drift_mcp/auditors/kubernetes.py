"""Read-only Kubernetes workload and RBAC manifest security auditor."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from drift_mcp.auditors.base import BaseAuditor, as_list, relative_posix_path
from drift_mcp.auditors.docker import DANGEROUS_CAPS, _is_unpinned_image
from drift_mcp.models import Domain, Finding, Severity
from drift_mcp.yaml_lite import load_yaml_documents

WORKLOAD_KINDS = {
    "Pod",
    "Deployment",
    "StatefulSet",
    "DaemonSet",
    "ReplicaSet",
    "Job",
    "CronJob",
}

RBAC_ROLE_KINDS = {"Role", "ClusterRole"}
RBAC_BINDING_KINDS = {"RoleBinding", "ClusterRoleBinding"}


def _extract_pod_spec(manifest: dict[str, Any]) -> dict[str, Any] | None:
    """Return PodSpec dict from a Kubernetes workload manifest."""
    kind = str(manifest.get("kind", ""))
    spec = manifest.get("spec")
    if not isinstance(spec, dict):
        return None
    if kind == "Pod":
        return spec
    if kind == "CronJob":
        job_tmpl = spec.get("jobTemplate")
        if isinstance(job_tmpl, dict):
            job_spec = job_tmpl.get("spec")
            if isinstance(job_spec, dict):
                tmpl = job_spec.get("template")
                if isinstance(tmpl, dict) and isinstance(tmpl.get("spec"), dict):
                    return tmpl["spec"]
        return None
    tmpl = spec.get("template")
    if isinstance(tmpl, dict) and isinstance(tmpl.get("spec"), dict):
        return tmpl["spec"]
    return None


class KubernetesAuditor(BaseAuditor):
    """Audits Kubernetes workloads, PodSecurity settings, and RBAC manifests read-only."""

    domain = Domain.KUBERNETES

    def can_audit(self, file_path: Path, content: str) -> bool:
        if file_path.suffix.lower() not in (".yaml", ".yml", ".json"):
            return False
        lowered_name = file_path.name.lower()
        if lowered_name.startswith(("docker-compose", "compose")):
            return False
        return ("apiVersion" in content and "kind" in content)

    def audit_file(self, file_path: Path, content: str, workspace_root: Path) -> list[Finding]:
        rel_path = relative_posix_path(file_path, workspace_root)
        docs = load_yaml_documents(content)
        findings: list[Finding] = []
        for doc in docs:
            if not isinstance(doc, dict):
                continue
            kind = str(doc.get("kind") or "")
            if not kind or not doc.get("apiVersion"):
                continue
            meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
            name = str(meta.get("name") or "unnamed")
            namespace = str(meta.get("namespace") or "default")
            resource_prefix = f"{kind}/{namespace}/{name}"

            if kind in WORKLOAD_KINDS:
                pod_spec = _extract_pod_spec(doc)
                if pod_spec is not None:
                    findings.extend(self._audit_pod_spec(rel_path, resource_prefix, pod_spec))
            elif kind in RBAC_ROLE_KINDS:
                findings.extend(self._audit_rbac_role(rel_path, resource_prefix, doc))
            elif kind in RBAC_BINDING_KINDS:
                findings.extend(self._audit_rbac_binding(rel_path, resource_prefix, doc))

        return findings

    def _audit_pod_spec(
        self,
        rel_path: str,
        resource_prefix: str,
        pod_spec: dict[str, Any],
    ) -> list[Finding]:
        findings: list[Finding] = []
        pod_sc = pod_spec.get("securityContext")
        if not isinstance(pod_sc, dict):
            pod_sc = {}

        # K8S-004: Host namespaces
        for host_key in ("hostNetwork", "hostPID", "hostIPC"):
            if pod_spec.get(host_key) is True:
                findings.append(
                    Finding(
                        rule_id="K8S-004",
                        domain=Domain.KUBERNETES,
                        severity=Severity.CRITICAL,
                        title=f"Pod shares host namespace ({host_key})",
                        description=f"Workload '{resource_prefix}' enables {host_key}: true.",
                        file_path=rel_path,
                        resource=f"{resource_prefix}/{host_key}",
                        remediation=f"Disable {host_key} unless strictly required for node-level infrastructure.",
                    )
                )

        # K8S-008: hostPath volume or automountServiceAccountToken
        for vol in as_list(pod_spec.get("volumes")):
            if isinstance(vol, dict) and isinstance(vol.get("hostPath"), dict):
                vol_name = str(vol.get("name") or "hostPath")
                host_path = str(vol["hostPath"].get("path") or "")
                findings.append(
                    Finding(
                        rule_id="K8S-008",
                        domain=Domain.KUBERNETES,
                        severity=Severity.MEDIUM,
                        title="Pod mounts hostPath volume",
                        description=f"Workload '{resource_prefix}' mounts hostPath '{host_path}' via volume '{vol_name}'.",
                        file_path=rel_path,
                        resource=f"{resource_prefix}/volume:{vol_name}",
                        remediation="Use PersistentVolumeClaims, ConfigMaps, or emptyDir instead of hostPath.",
                    )
                )

        if pod_spec.get("automountServiceAccountToken") is True:
            findings.append(
                Finding(
                    rule_id="K8S-008",
                    domain=Domain.KUBERNETES,
                    severity=Severity.MEDIUM,
                    title="ServiceAccount token automounted",
                    description=f"Workload '{resource_prefix}' explicitly sets automountServiceAccountToken: true.",
                    file_path=rel_path,
                    resource=f"{resource_prefix}/automountServiceAccountToken",
                    remediation="Set automountServiceAccountToken: false unless the workload calls the Kubernetes API.",
                )
            )

        containers: list[tuple[str, dict[str, Any]]] = []
        for list_key in ("containers", "initContainers", "ephemeralContainers"):
            for entry in as_list(pod_spec.get(list_key)):
                if isinstance(entry, dict):
                    containers.append((list_key, entry))

        for _, container in containers:
            c_name = str(container.get("name") or "container")
            c_ref = f"{resource_prefix}/container:{c_name}"
            sc = container.get("securityContext")
            if not isinstance(sc, dict):
                sc = {}

            # K8S-001: privileged container
            if sc.get("privileged") is True:
                findings.append(
                    Finding(
                        rule_id="K8S-001",
                        domain=Domain.KUBERNETES,
                        severity=Severity.CRITICAL,
                        title="Privileged Kubernetes container",
                        description=f"Container '{c_name}' in '{resource_prefix}' runs with privileged: true.",
                        file_path=rel_path,
                        resource=f"{c_ref}/privileged",
                        remediation="Remove privileged: true and adhere to Pod Security Standards (Restricted).",
                    )
                )

            # K8S-002: allowPrivilegeEscalation
            allow_pe = sc.get("allowPrivilegeEscalation")
            if allow_pe is not False:
                findings.append(
                    Finding(
                        rule_id="K8S-002",
                        domain=Domain.KUBERNETES,
                        severity=Severity.HIGH,
                        title="Container allows privilege escalation",
                        description=f"Container '{c_name}' does not set allowPrivilegeEscalation: false.",
                        file_path=rel_path,
                        resource=f"{c_ref}/allowPrivilegeEscalation",
                        remediation="Explicitly set securityContext.allowPrivilegeEscalation: false.",
                    )
                )

            # K8S-003: runAsNonRoot / runAsUser == 0
            eff_non_root = sc.get("runAsNonRoot")
            if eff_non_root is None:
                eff_non_root = pod_sc.get("runAsNonRoot")
            eff_uid = sc.get("runAsUser", pod_sc.get("runAsUser"))

            if eff_uid == 0 or eff_non_root is not True:
                findings.append(
                    Finding(
                        rule_id="K8S-003",
                        domain=Domain.KUBERNETES,
                        severity=Severity.HIGH,
                        title="Container may run as root",
                        description=f"Container '{c_name}' lacks runAsNonRoot: true or specifies runAsUser: 0.",
                        file_path=rel_path,
                        resource=f"{c_ref}/runAsNonRoot",
                        remediation="Set runAsNonRoot: true and specify a non-zero runAsUser (e.g., 10001).",
                    )
                )

            # K8S-005: dangerous capabilities
            caps = sc.get("capabilities")
            if isinstance(caps, dict):
                added = [str(c).strip().upper() for c in as_list(caps.get("add"))]
                dangerous = [c for c in added if c in DANGEROUS_CAPS]
                if dangerous:
                    findings.append(
                        Finding(
                            rule_id="K8S-005",
                            domain=Domain.KUBERNETES,
                            severity=Severity.HIGH,
                            title="Dangerous Linux capabilities added to container",
                            description=f"Container '{c_name}' adds dangerous capabilities: {', '.join(dangerous)}.",
                            file_path=rel_path,
                            resource=f"{c_ref}/capabilities",
                            remediation="Drop ALL capabilities (capabilities.drop: [ALL]) and avoid SYS_ADMIN/NET_ADMIN/ALL.",
                            metadata={"capabilities": dangerous},
                        )
                    )

            # K8S-006: resource limits and unpinned image tags
            resources = container.get("resources")
            limits = resources.get("limits") if isinstance(resources, dict) else None
            if not isinstance(limits, dict) or not (limits.get("cpu") and limits.get("memory")):
                findings.append(
                    Finding(
                        rule_id="K8S-006",
                        domain=Domain.KUBERNETES,
                        severity=Severity.MEDIUM,
                        title="Container missing CPU/memory resource limits",
                        description=f"Container '{c_name}' omits resources.limits.cpu or resources.limits.memory.",
                        file_path=rel_path,
                        resource=f"{c_ref}/resources",
                        remediation="Define explicit CPU and memory requests and limits to mitigate noisy-neighbor/DoS risks.",
                    )
                )

            image = container.get("image")
            if isinstance(image, str) and _is_unpinned_image(image):
                findings.append(
                    Finding(
                        rule_id="K8S-006",
                        domain=Domain.KUBERNETES,
                        severity=Severity.MEDIUM,
                        title="Unpinned container image in Kubernetes manifest",
                        description=f"Container '{c_name}' uses unpinned image '{image}'.",
                        file_path=rel_path,
                        resource=f"{c_ref}/image",
                        remediation="Pin container images to immutable release tags or SHA-256 digests.",
                    )
                )

        return findings

    def _audit_rbac_role(
        self,
        rel_path: str,
        resource_prefix: str,
        doc: dict[str, Any],
    ) -> list[Finding]:
        findings: list[Finding] = []
        for idx, rule in enumerate(as_list(doc.get("rules"))):
            if not isinstance(rule, dict):
                continue
            verbs = [str(v).strip() for v in as_list(rule.get("verbs"))]
            resources = [str(r).strip() for r in as_list(rule.get("resources"))]
            if "*" in verbs or "*" in resources:
                findings.append(
                    Finding(
                        rule_id="K8S-007",
                        domain=Domain.KUBERNETES,
                        severity=Severity.CRITICAL,
                        title="Wildcard RBAC Role/ClusterRole permissions",
                        description=f"RBAC rule #{idx} in '{resource_prefix}' grants wildcard verbs={verbs} resources={resources}.",
                        file_path=rel_path,
                        resource=f"{resource_prefix}/rule-{idx}",
                        remediation="Scope RBAC rules to explicit API resources and minimal verbs (get, list, watch).",
                    )
                )
        return findings

    def _audit_rbac_binding(
        self,
        rel_path: str,
        resource_prefix: str,
        doc: dict[str, Any],
    ) -> list[Finding]:
        findings: list[Finding] = []
        role_ref = doc.get("roleRef")
        if isinstance(role_ref, dict) and str(role_ref.get("name", "")) == "cluster-admin":
            findings.append(
                Finding(
                    rule_id="K8S-007",
                    domain=Domain.KUBERNETES,
                    severity=Severity.CRITICAL,
                    title="RBAC binding grants cluster-admin",
                    description=f"'{resource_prefix}' binds subjects to built-in 'cluster-admin' ClusterRole.",
                    file_path=rel_path,
                    resource=f"{resource_prefix}/cluster-admin",
                    remediation="Replace cluster-admin bindings with namespace-scoped least-privilege Roles.",
                )
            )
        return findings
