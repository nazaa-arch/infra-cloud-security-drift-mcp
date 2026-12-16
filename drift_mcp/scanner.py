"""Read-only workspace scanner orchestrating IAM, Docker, and Kubernetes auditors."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Sequence

from drift_mcp.auditors import DockerAuditor, IamAuditor, KubernetesAuditor
from drift_mcp.auditors.base import BaseAuditor, relative_posix_path
from drift_mcp.models import AuditSummary, Domain, Finding, utc_now_iso

IGNORED_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    ".drift-mcp",
    ".next",
    "dist",
    "build",
    "out",
}

MAX_FILE_BYTES = 1_048_576  # 1 MiB guard for config files


def _build_auditors(domains: Sequence[Domain] | None) -> list[BaseAuditor]:
    registry: dict[Domain, BaseAuditor] = {
        Domain.IAM: IamAuditor(),
        Domain.DOCKER: DockerAuditor(),
        Domain.KUBERNETES: KubernetesAuditor(),
    }
    if not domains:
        return [registry[Domain.IAM], registry[Domain.DOCKER], registry[Domain.KUBERNETES]]
    seen: set[Domain] = set()
    selected: list[BaseAuditor] = []
    for dom in domains:
        if dom not in seen:
            seen.add(dom)
            selected.append(registry[dom])
    return selected


def _iter_candidate_files(target: Path) -> list[Path]:
    """Collect candidate config files recursively without following symlinks or modifying disk."""
    if target.is_file():
        return [target]
    if not target.exists():
        raise FileNotFoundError(f"Scan target does not exist: {target}")

    files: list[Path] = []
    for item in sorted(target.rglob("*")):
        if any(part in IGNORED_DIRS for part in item.parts):
            continue
        if not item.is_file() or item.is_symlink():
            continue
        name = item.name.lower()
        suffix = item.suffix.lower()
        is_dockerfile = name == "dockerfile" or name.startswith("dockerfile.") or name.endswith(".dockerfile")
        if is_dockerfile or suffix in (".json", ".yaml", ".yml"):
            files.append(item)
    return files


class WorkspaceScanner:
    """Strictly read-only multi-domain infrastructure configuration scanner."""

    def scan(
        self,
        target_path: str | Path,
        domains: Sequence[Domain] | None = None,
    ) -> AuditSummary:
        """Scan a file or directory read-only and return sorted findings + config hashes."""
        target = Path(target_path).resolve()
        workspace_root = target.parent if target.is_file() else target
        auditors = _build_auditors(domains)

        scanned_files: list[str] = []
        config_hashes: dict[str, str] = {}
        findings: list[Finding] = []

        for file_path in _iter_candidate_files(target):
            try:
                if file_path.stat().st_size > MAX_FILE_BYTES:
                    continue
                content = file_path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue

            matched_auditors = [aud for aud in auditors if aud.can_audit(file_path, content)]
            if not matched_auditors:
                continue

            rel_path = relative_posix_path(file_path, workspace_root)
            scanned_files.append(rel_path)
            config_hashes[rel_path] = hashlib.sha256(content.encode("utf-8")).hexdigest()[:16]

            for auditor in matched_auditors:
                findings.extend(auditor.audit_file(file_path, content, workspace_root))

        findings.sort(
            key=lambda f: (
                -f.severity.rank,
                f.domain.value,
                f.file_path,
                f.rule_id,
                f.resource,
            )
        )

        return AuditSummary(
            workspace_root=str(workspace_root),
            scanned_at=utc_now_iso(),
            files_scanned=sorted(scanned_files),
            config_hashes=config_hashes,
            findings=findings,
        )
