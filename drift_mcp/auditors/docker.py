"""Read-only Docker & Docker Compose security auditor."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from drift_mcp.auditors.base import (
    BaseAuditor,
    as_list,
    looks_like_hardcoded_secret,
    relative_posix_path,
)
from drift_mcp.models import Domain, Finding, Severity
from drift_mcp.yaml_lite import load_yaml_documents

SENSITIVE_PORTS = {"22", "2375", "2376", "3389"}
DANGEROUS_CAPS = {"ALL", "SYS_ADMIN", "SYS_PTRACE", "NET_ADMIN", "SYS_MODULE"}
SENSITIVE_HOST_PATHS = {"/", "/etc", "/root", "/var/run/docker.sock", "/proc", "/sys"}
PIPE_TO_SHELL_RE = re.compile(r"(?i)\b(curl|wget)\b.*\|\s*(sh|bash|zsh|ash)\b")


def _parse_key_val_pairs(line: str) -> list[tuple[str, str]]:
    """Parse Dockerfile ENV/ARG key=value or key value syntax."""
    tokens = line.strip()
    if not tokens:
        return []
    if "=" in tokens:
        pairs: list[tuple[str, str]] = []
        for match in re.finditer(r"([A-Za-z_][A-Za-z0-9_]*)=(\"[^\"]*\"|'[^']*'|[^\s]+)", tokens):
            key = match.group(1)
            val = match.group(2).strip("'\"")
            pairs.append((key, val))
        if pairs:
            return pairs
    parts = tokens.split(None, 1)
    if len(parts) == 2:
        return [(parts[0], parts[1].strip("'\""))]
    return []


def _is_unpinned_image(image: str) -> bool:
    """Return True if an image uses ':latest' or lacks both tag and '@sha256:' digest."""
    img = image.strip()
    if not img or img.startswith("$"):
        return False
    if "@sha256:" in img:
        return False
    # Handle optional registry port (e.g., localhost:5000/repo:tag)
    last_segment = img.rsplit("/", 1)[-1]
    if ":" not in last_segment:
        return True
    tag = last_segment.split(":", 1)[1].lower()
    return tag == "latest"


class DockerAuditor(BaseAuditor):
    """Audits Dockerfiles and docker-compose YAML files read-only."""

    domain = Domain.DOCKER

    def can_audit(self, file_path: Path, content: str) -> bool:
        name = file_path.name.lower()
        if name == "dockerfile" or name.startswith("dockerfile.") or name.endswith(".dockerfile"):
            return True
        if name.startswith(("docker-compose", "compose")) and file_path.suffix.lower() in (".yml", ".yaml"):
            return True
        return False

    def audit_file(self, file_path: Path, content: str, workspace_root: Path) -> list[Finding]:
        rel_path = relative_posix_path(file_path, workspace_root)
        name = file_path.name.lower()
        if name == "dockerfile" or name.startswith("dockerfile.") or name.endswith(".dockerfile"):
            return self._audit_dockerfile(rel_path, content)
        return self._audit_compose(rel_path, content)

    def _audit_dockerfile(self, rel_path: str, content: str) -> list[Finding]:
        findings: list[Finding] = []
        lines = content.splitlines()
        last_user: tuple[int, str] | None = None
        seen_from = False

        # Join backslash-continued lines while preserving starting line numbers
        logical_lines: list[tuple[int, str]] = []
        buf = ""
        start_line = 1
        for idx, raw in enumerate(lines, start=1):
            stripped = raw.strip()
            if not buf and (not stripped or stripped.startswith("#")):
                continue
            if not buf:
                start_line = idx
            if stripped.endswith("\\"):
                buf += stripped[:-1] + " "
            else:
                buf += stripped
                logical_lines.append((start_line, buf.strip()))
                buf = ""
        if buf:
            logical_lines.append((start_line, buf.strip()))

        for line_no, stmt in logical_lines:
            parts = stmt.split(None, 1)
            if not parts:
                continue
            instr = parts[0].upper()
            arg = parts[1].strip() if len(parts) > 1 else ""

            if instr == "FROM":
                seen_from = True
                image_token = arg.split()[0] if arg else ""
                if image_token and image_token.lower() != "scratch" and _is_unpinned_image(image_token):
                    findings.append(
                        Finding(
                            rule_id="DOC-002",
                            domain=Domain.DOCKER,
                            severity=Severity.MEDIUM,
                            title="Unpinned container base image",
                            description=f"Base image '{image_token}' uses ':latest' or omits an explicit version tag/digest.",
                            file_path=rel_path,
                            resource=f"FROM:{image_token}",
                            line=line_no,
                            remediation="Pin the base image to an immutable version tag and SHA-256 digest.",
                        )
                    )
            elif instr == "USER":
                user_val = arg.split(":", 1)[0].strip()
                last_user = (line_no, user_val)
            elif instr in ("ENV", "ARG"):
                for key, val in _parse_key_val_pairs(arg):
                    if looks_like_hardcoded_secret(key, val):
                        findings.append(
                            Finding(
                                rule_id="DOC-003",
                                domain=Domain.DOCKER,
                                severity=Severity.CRITICAL,
                                title="Hardcoded secret in Dockerfile instruction",
                                description=f"Instruction {instr} defines '{key}' with a literal credential-like value.",
                                file_path=rel_path,
                                resource=f"{instr}:{key}",
                                line=line_no,
                                remediation="Inject secrets at runtime via secret mounts or external secret managers, never in Dockerfile ENV/ARG.",
                            )
                        )
            elif instr == "ADD":
                src = arg.split()[0] if arg else ""
                if src.startswith(("http://", "https://")):
                    findings.append(
                        Finding(
                            rule_id="DOC-004",
                            domain=Domain.DOCKER,
                            severity=Severity.HIGH,
                            title="Remote URL fetched with ADD instruction",
                            description=f"ADD fetches remote artifact '{src}' without integrity verification.",
                            file_path=rel_path,
                            resource=f"ADD:{src}",
                            line=line_no,
                            remediation="Use curl/wget with TLS + SHA-256 checksum verification, or COPY from a verified build stage.",
                        )
                    )
            elif instr == "RUN":
                if PIPE_TO_SHELL_RE.search(arg):
                    findings.append(
                        Finding(
                            rule_id="DOC-004",
                            domain=Domain.DOCKER,
                            severity=Severity.HIGH,
                            title="Unverified remote script piped to shell",
                            description="RUN downloads and pipes a remote script directly into sh/bash.",
                            file_path=rel_path,
                            resource=f"RUN:line-{line_no}",
                            line=line_no,
                            remediation="Download artifacts explicitly, verify their cryptographic checksum/signature, then execute.",
                        )
                    )
            elif instr == "EXPOSE":
                for token in arg.split():
                    port = token.split("/", 1)[0].strip()
                    if port in SENSITIVE_PORTS:
                        findings.append(
                            Finding(
                                rule_id="DOC-007",
                                domain=Domain.DOCKER,
                                severity=Severity.MEDIUM,
                                title="Sensitive administrative port exposed",
                                description=f"Dockerfile exposes sensitive port '{port}'.",
                                file_path=rel_path,
                                resource=f"EXPOSE:{port}",
                                line=line_no,
                                remediation="Avoid exposing SSH/Docker daemon/RDP ports from application containers.",
                            )
                        )

        if seen_from:
            if last_user is None or last_user[1].lower() in ("root", "0"):
                findings.append(
                    Finding(
                        rule_id="DOC-001",
                        domain=Domain.DOCKER,
                        severity=Severity.HIGH,
                        title="Container runs as root user",
                        description="Dockerfile does not switch to a non-root USER (or explicitly sets USER root/0).",
                        file_path=rel_path,
                        resource="USER:root",
                        line=last_user[0] if last_user else None,
                        remediation="Create and switch to a dedicated non-root user (e.g., USER 10001:10001).",
                    )
                )

        return findings

    def _audit_compose(self, rel_path: str, content: str) -> list[Finding]:
        findings: list[Finding] = []
        docs = load_yaml_documents(content)
        for doc in docs:
            if not isinstance(doc, dict):
                continue
            services = doc.get("services")
            if not isinstance(services, dict):
                continue
            for svc_name, svc in services.items():
                if not isinstance(svc, dict):
                    continue
                svc_label = str(svc_name)

                if svc.get("privileged") is True:
                    findings.append(
                        Finding(
                            rule_id="DOC-005",
                            domain=Domain.DOCKER,
                            severity=Severity.CRITICAL,
                            title="Privileged Docker Compose service",
                            description=f"Service '{svc_label}' sets privileged: true, granting full host kernel capabilities.",
                            file_path=rel_path,
                            resource=f"service:{svc_label}/privileged",
                            remediation="Remove privileged: true and drop unnecessary Linux capabilities.",
                        )
                    )

                for cap in as_list(svc.get("cap_add")):
                    cap_name = str(cap).strip().upper()
                    if cap_name in DANGEROUS_CAPS:
                        findings.append(
                            Finding(
                                rule_id="DOC-005",
                                domain=Domain.DOCKER,
                                severity=Severity.CRITICAL,
                                title="Dangerous Linux capability added in Compose",
                                description=f"Service '{svc_label}' adds dangerous capability '{cap_name}'.",
                                file_path=rel_path,
                                resource=f"service:{svc_label}/cap_add:{cap_name}",
                                remediation="Drop ALL capabilities (cap_drop: [ALL]) and avoid SYS_ADMIN/ALL.",
                            )
                        )

                image = svc.get("image")
                if isinstance(image, str) and _is_unpinned_image(image):
                    findings.append(
                        Finding(
                            rule_id="DOC-002",
                            domain=Domain.DOCKER,
                            severity=Severity.MEDIUM,
                            title="Unpinned Compose service image",
                            description=f"Service '{svc_label}' references unpinned image '{image}'.",
                            file_path=rel_path,
                            resource=f"service:{svc_label}/image",
                            remediation="Pin the container image tag or SHA-256 digest.",
                        )
                    )

                for mode_key in ("network_mode", "pid", "ipc"):
                    if str(svc.get(mode_key, "")).strip().lower() == "host":
                        findings.append(
                            Finding(
                                rule_id="DOC-006",
                                domain=Domain.DOCKER,
                                severity=Severity.CRITICAL,
                                title="Host namespace shared in Compose service",
                                description=f"Service '{svc_label}' configures {mode_key}: host.",
                                file_path=rel_path,
                                resource=f"service:{svc_label}/{mode_key}:host",
                                remediation=f"Remove {mode_key}: host to preserve container namespace isolation.",
                            )
                        )

                for vol in as_list(svc.get("volumes")):
                    host_src = ""
                    if isinstance(vol, str):
                        host_src = vol.split(":", 1)[0].strip()
                    elif isinstance(vol, dict):
                        host_src = str(vol.get("source") or "").strip()
                    if host_src in SENSITIVE_HOST_PATHS:
                        findings.append(
                            Finding(
                                rule_id="DOC-006",
                                domain=Domain.DOCKER,
                                severity=Severity.CRITICAL,
                                title="Sensitive host path mounted into container",
                                description=f"Service '{svc_label}' mounts sensitive host path '{host_src}'.",
                                file_path=rel_path,
                                resource=f"service:{svc_label}/volume:{host_src}",
                                remediation="Avoid mounting docker.sock or host root/system paths into containers.",
                            )
                        )

                env_data = svc.get("environment")
                if isinstance(env_data, dict):
                    for key, val in env_data.items():
                        if looks_like_hardcoded_secret(str(key), val):
                            findings.append(
                                Finding(
                                    rule_id="DOC-003",
                                    domain=Domain.DOCKER,
                                    severity=Severity.CRITICAL,
                                    title="Hardcoded secret in Compose environment",
                                    description=f"Service '{svc_label}' sets literal secret in environment variable '{key}'.",
                                    file_path=rel_path,
                                    resource=f"service:{svc_label}/env:{key}",
                                    remediation="Reference secrets via Docker secrets or runtime environment variable substitution (${VAR}).",
                                )
                            )
                elif isinstance(env_data, list):
                    for entry in env_data:
                        if isinstance(entry, str) and "=" in entry:
                            key, val = entry.split("=", 1)
                            if looks_like_hardcoded_secret(key.strip(), val.strip()):
                                findings.append(
                                    Finding(
                                        rule_id="DOC-003",
                                        domain=Domain.DOCKER,
                                        severity=Severity.CRITICAL,
                                        title="Hardcoded secret in Compose environment",
                                        description=f"Service '{svc_label}' sets literal secret in environment variable '{key.strip()}'.",
                                        file_path=rel_path,
                                        resource=f"service:{svc_label}/env:{key.strip()}",
                                        remediation="Reference secrets via Docker secrets or runtime environment variable substitution (${VAR}).",
                                    )
                                )

                user_val = str(svc.get("user", "")).strip().lower()
                if user_val in ("root", "0", "0:0"):
                    findings.append(
                        Finding(
                            rule_id="DOC-001",
                            domain=Domain.DOCKER,
                            severity=Severity.HIGH,
                            title="Compose service explicitly runs as root",
                            description=f"Service '{svc_label}' explicitly sets user '{svc.get('user')}'.",
                            file_path=rel_path,
                            resource=f"service:{svc_label}/user:root",
                            remediation="Run the service with a non-root UID/GID (e.g., user: '10001:10001').",
                        )
                    )

        return findings
