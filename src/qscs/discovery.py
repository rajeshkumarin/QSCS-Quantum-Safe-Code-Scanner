"""Read-only file discovery."""
from __future__ import annotations

import fnmatch
import os
from dataclasses import dataclass
from pathlib import Path

from .detect.deps import is_dependency_file

DEFAULT_EXCLUDE_DIRS = {
    ".git", ".hg", ".svn", ".bzr", ".idea", ".vscode", "node_modules", "bower_components", "vendor", "dist",
    "build", "target", "out", "__pycache__", ".venv", "venv", ".tox", ".nox", ".mypy_cache", ".pytest_cache",
    ".ruff_cache", "coverage", ".terraform", ".gradle", ".next", ".nuxt", ".cache", "site-packages", "qscs-report",
    ".eggs",
}
TEXT_SUFFIXES = {
    ".py", ".pyi", ".php", ".js", ".gs", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte", ".java", ".kt", ".kts",
    ".scala", ".sc", ".groovy", ".gradle", ".go", ".rs", ".rb", ".rake", ".cs", ".fs", ".vb", ".c", ".h", ".cc",
    ".cpp", ".cxx", ".hpp", ".hh", ".hxx", ".m", ".mm", ".swift", ".dart", ".lua", ".pl", ".pm", ".r", ".ex",
    ".exs", ".erl", ".sol", ".proto", ".sh", ".bash", ".zsh", ".ksh", ".ps1", ".psm1", ".sql", ".yaml", ".yml",
    ".json", ".jsonc", ".toml", ".ini", ".conf", ".cnf", ".cfg", ".properties", ".security", ".xml", ".plist",
    ".csproj", ".fsproj", ".vbproj", ".props", ".targets", ".config", ".tf", ".tfvars", ".hcl", ".md", ".markdown",
    ".rst", ".adoc", ".txt", ".lock", ".pem", ".crt", ".cer", ".key", ".pub", ".csr", ".env", ".example",
    ".sample", ".j2", ".tpl", ".service", ".html", ".htm",
}
TEXT_NAMES = {
    "dockerfile", "containerfile", "makefile", "jenkinsfile", "vagrantfile", "gemfile", "rakefile", "podfile",
    "sshd_config", "ssh_config", "authorized_keys", "known_hosts", ".htaccess", "caddyfile", "pipfile", "go.sum",
    "go.mod", ".env", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519",
}
BINARY_CERT_SUFFIXES = {".der", ".cer", ".crt", ".p12", ".pfx", ".jks", ".keystore", ".bks"}
DEFAULT_MAX_BYTES = 2 * 1024 * 1024
DEPENDENCY_MAX_BYTES = 32 * 1024 * 1024


@dataclass(frozen=True)
class Candidate:
    path: Path
    rel: str
    size: int
    limit: int


def _is_candidate(name: str) -> bool:
    low = name.lower()
    suffix = os.path.splitext(low)[1]
    return (suffix in TEXT_SUFFIXES or low in TEXT_NAMES or low.startswith((".env", "dockerfile"))
            or low.endswith((".dockerfile", "_config")) or suffix in BINARY_CERT_SUFFIXES
            or (low.startswith("id_") and suffix in ("", ".key"))
            or low.startswith("ssh_host_") or low.endswith(("_key", "-key"))
            or is_dependency_file(name))


def load_ignore_file(root: Path) -> list[str]:
    p = root / ".qscsignore"
    if not p.is_file() or p.is_symlink():
        return []
    pats = []
    for line in p.read_text("utf-8", "replace").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            pats.append(line)
    return pats


def _match(rel: str, name: str, patterns: list[str]) -> bool:
    for pat in patterns:
        p = pat.rstrip("/")
        if p.startswith("/"):
            p = p[1:]
            if fnmatch.fnmatch(rel, p) or rel.startswith(p + "/"):
                return True
            continue
        if fnmatch.fnmatch(name, p) or fnmatch.fnmatch(rel, p) or rel.startswith(p + "/") or \
                fnmatch.fnmatch(rel, f"*/{p}") or f"/{p}/" in f"/{rel}/":
            return True
    return False


def discover(root: Path, excludes: list[str] | None = None, exclude_paths: list[Path] | None = None,
             max_bytes: int = DEFAULT_MAX_BYTES):
    """Yield Candidates; also returns skip counts through the 'skipped' list attribute."""
    patterns = list(excludes or []) + load_ignore_file(root)
    ex_paths = [p.resolve() for p in (exclude_paths or [])]
    skipped = {"excluded": 0, "too_large": 0, "symlink": 0, "unreadable": 0}
    out: list[Candidate] = []
    for base, dirs, files in os.walk(root, followlinks=False):
        bpath = Path(base)
        keep = []
        for d in sorted(dirs):
            full = bpath / d
            rel = full.relative_to(root).as_posix()
            if d in DEFAULT_EXCLUDE_DIRS or full.is_symlink() or _match(rel, d, patterns) or \
                    any(full.resolve() == ep for ep in ex_paths):
                skipped["excluded"] += 1
                continue
            keep.append(d)
        dirs[:] = keep
        for name in sorted(files):
            full = bpath / name
            rel = full.relative_to(root).as_posix()
            if not _is_candidate(name):
                continue
            if full.is_symlink():
                skipped["symlink"] += 1
                continue
            if _match(rel, name, patterns):
                skipped["excluded"] += 1
                continue
            try:
                size = full.stat().st_size
            except OSError:
                skipped["unreadable"] += 1
                continue
            limit = DEPENDENCY_MAX_BYTES if is_dependency_file(name) else max_bytes
            if size > limit:
                skipped["too_large"] += 1
                continue
            out.append(Candidate(full, rel, size, limit))
    return out, skipped
