"""Shared helpers and base interface for read-only infrastructure auditors."""

from __future__ import annotations

import re
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Iterable

from drift_mcp.models import Domain, Finding

SECRET_KEY_PATTERN = re.compile(
    r"(?i)(password|passwd|pwd|secret|api[_-]?key|access[_-]?key|private[_-]?key|auth[_-]?token|jwt[_-]?secret|db[_-]?pass|token)"
)
AWS_ACCESS_KEY_PATTERN = re.compile(r"AKIA[0-9A-Z]{16}")
PLACEHOLDER_SECRET_VALUES = {
    "",
    "changeme",
    "replace-me",
    "placeholder",
    "example",
    "none",
    "null",
    "false",
    "true",
}


def as_list(value: object) -> list[object]:
    """Normalize a scalar or list into a Python list."""
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def looks_like_hardcoded_secret(key: str, value: object) -> bool:
    """Return True if key/value looks like a hardcoded credential rather than an env var reference."""
    if not isinstance(value, str):
        return False
    val = value.strip()
    if AWS_ACCESS_KEY_PATTERN.search(val):
        return True
    if not SECRET_KEY_PATTERN.search(key):
        return False
    if not val or val.lower() in PLACEHOLDER_SECRET_VALUES:
        return False
    # Ignore variable substitutions like ${SECRET} or $(SECRET) or $SECRET
    if val.startswith(("$", "${", "$(")):
        return False
    return len(val) >= 4


def relative_posix_path(path: Path, workspace_root: Path) -> str:
    """Return workspace-relative POSIX path string."""
    try:
        return path.resolve().relative_to(workspace_root.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


class BaseAuditor(ABC):
    """Abstract base class for read-only domain security auditors."""

    domain: Domain

    @abstractmethod
    def can_audit(self, file_path: Path, content: str) -> bool:
        """Return True if the file is relevant to this auditor."""

    @abstractmethod
    def audit_file(self, file_path: Path, content: str, workspace_root: Path) -> list[Finding]:
        """Audit a single file read-only and return findings."""

    def audit_files(
        self,
        files: Iterable[tuple[Path, str]],
        workspace_root: Path,
    ) -> list[Finding]:
        """Audit all matching files in a workspace."""
        findings: list[Finding] = []
        for file_path, content in files:
            if self.can_audit(file_path, content):
                findings.extend(self.audit_file(file_path, content, workspace_root))
        return findings
