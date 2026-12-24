"""From-zero k=0 deterministic PVF-World crap filter (pure Python stdlib).

Implements orthogonal mechanical defect detectors derived strictly from
published PVF-World rubric axes (C1..C6) with zero external dependencies,
zero pickle, and explicit separation between mechanical k=0 checks and the
unobserved semantic frontier (certifies_zero_unknowns = False).
"""

from __future__ import annotations

import ast
import dataclasses
import os
import pathlib
import re
import subprocess
import tempfile
import time
from typing import Any

FILTER_SCHEMA = "atlas_crap_filter_report/v1"

# Generic user-home path detector (never hardcodes a specific operator username).
_HOME_PATH_RE = re.compile(
    r"(?:(?<![A-Za-z0-9_])/(?:home|Users)/([A-Za-z0-9._-]+)(?=/|['\"\s,;:\)\]]|$))"
)
_GENERIC_USER_PLACEHOLDERS = frozenset(
    {
        "user",
        "username",
        "youruser",
        "your_user",
        "your-username",
        "you",
        "runner",
        "ubuntu",
        "vscode",
        "dev",
        "alice",
        "bob",
        "example",
        "app",
        "nobody",
        "root",
        "ci",
        "actions",
        "docker",
        "workspace",
    }
)
_INTERNAL_MOUNT_RE = re.compile(
    r"(?<![A-Za-z0-9_])/mnt/(?:nvme|storage[0-9a-zA-Z_-]*)/[A-Za-z0-9._/-]+"
)
_HYPE_RE = re.compile(
    r"\b(?:rock-solid|seamlessly|seamless|groundbreaking|revolutionary|game-changing|unprecedented|state-of-the-art)\b",
    re.IGNORECASE,
)
_EXACT_ZERO_P_RE = re.compile(
    r'"(?:exact_two_sided_p|exact_p|p_value|mcnemar_p)"\s*:\s*0\.0\b'
)
_SECRET_LITERAL_RE = re.compile(
    r"(?:sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{30,}|AKIA[0-9A-Z]{16})"
)
_TEXT_EXTS = frozenset(
    {
        ".py",
        ".md",
        ".txt",
        ".json",
        ".toml",
        ".yaml",
        ".yml",
        ".sh",
        ".js",
        ".ts",
        ".html",
        ".c",
        ".h",
        ".cu",
        ".cpp",
        ".hpp",
        ".v",
        ".sv",
        ".lean",
        ".cfg",
        ".ini",
    }
)
_SKIP_DIRS = frozenset({".git", "__pycache__", ".venv", "venv", "node_modules", ".pytest_cache"})
_NAIVE_KEYWORDS = ("pickle", "torch.load", "/home/", "seamless", "TODO", "mock")


@dataclasses.dataclass(frozen=True)
class Finding:
    check: str
    rule_id: str
    severity: str
    path: str
    line: int
    snippet: str

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


def _iter_repo_files(root: pathlib.Path) -> list[pathlib.Path]:
    out: list[pathlib.Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
        for fn in sorted(filenames):
            p = pathlib.Path(dirpath) / fn
            if p.is_symlink() or not p.is_file():
                continue
            out.append(p)
    return out


def _is_test_or_scanner_line(rel: str, line_text: str) -> bool:
    low_rel = rel.lower()
    low_line = line_text.lower()
    if any(tok in low_line for tok in ("assertnotin", "regex", "re.compile", "forbidden", "banned")):
        return True
    if "test_" in low_rel and ("assert" in low_line or "pattern" in low_line or "mock" in low_line):
        return True
    return False


def _scan_python_ast(rel: str, src: str, findings: list[Finding]) -> None:
    try:
        tree = ast.parse(src, filename=rel)
    except SyntaxError:
        return
    lines = src.splitlines()

    def _snip(lineno: int) -> str:
        if 1 <= lineno <= len(lines):
            return lines[lineno - 1].strip()[:140]
        return ""

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        fn = node.func
        attr = fn.attr if isinstance(fn, ast.Attribute) else None
        name = fn.id if isinstance(fn, ast.Name) else None
        base = fn.value.id if isinstance(fn, ast.Attribute) and isinstance(fn.value, ast.Name) else None
        kw = {k.arg: k.value for k in node.keywords if k.arg is not None}

        # 1. pickle.load / pickle.loads
        if base in ("pickle", "_pickle", "cPickle", "dill", "cloudpickle") and attr in ("load", "loads"):
            findings.append(Finding("C5", "C5_PICKLE_LOAD", "FAIL", rel, node.lineno, _snip(node.lineno)))

        # 2. torch.load without weights_only=True
        if base == "torch" and attr == "load":
            wo = kw.get("weights_only")
            is_safe = isinstance(wo, ast.Constant) and wo.value is True
            if not is_safe:
                findings.append(Finding("C5", "C5_UNSAFE_TORCH_LOAD", "FAIL", rel, node.lineno, _snip(node.lineno)))

        # 3. np.load(..., allow_pickle=True)
        if attr == "load" and base in ("np", "numpy"):
            ap = kw.get("allow_pickle")
            if isinstance(ap, ast.Constant) and ap.value is True:
                findings.append(Finding("C5", "C5_NUMPY_ALLOW_PICKLE", "FAIL", rel, node.lineno, _snip(node.lineno)))

        # 4. yaml.load without SafeLoader
        if base == "yaml" and attr == "load":
            loader = kw.get("Loader")
            loader_txt = ast.unparse(loader) if loader is not None else ""
            if "SafeLoader" not in loader_txt and "CSafeLoader" not in loader_txt:
                findings.append(Finding("C5", "C5_UNSAFE_YAML_LOAD", "FAIL", rel, node.lineno, _snip(node.lineno)))

        # 5. eval() / exec() on runtime code
        if name in ("eval", "exec"):
            findings.append(Finding("C5", "C5_EVAL_EXEC", "WARN", rel, node.lineno, _snip(node.lineno)))

        # 6. subprocess(..., shell=True)
        if attr in ("run", "call", "Popen", "check_call", "check_output"):
            sh = kw.get("shell")
            if isinstance(sh, ast.Constant) and sh.value is True:
                findings.append(Finding("C5", "C5_SUBPROCESS_SHELL_TRUE", "WARN", rel, node.lineno, _snip(node.lineno)))


def scan_directory(root: str | pathlib.Path) -> dict[str, Any]:
    """Run all k=0 mechanical PVF-World detectors on a directory tree."""
    t0 = time.perf_counter()
    root_path = pathlib.Path(root).resolve()
    files = _iter_repo_files(root_path)
    findings: list[Finding] = []
    rel_names = {str(p.relative_to(root_path)) for p in files}

    # Rule: root LICENSE presence and full-text check (not a short URL stub)
    license_candidates = [n for n in ("LICENSE", "LICENSE.txt", "LICENSE.md", "COPYING") if n in rel_names]
    if not license_candidates:
        findings.append(Finding("C5", "C5_MISSING_LICENSE", "FAIL", "LICENSE", 0, "Root LICENSE file missing"))
    else:
        lic_file = root_path / license_candidates[0]
        lic_lines = lic_file.read_text(encoding="utf-8", errors="replace").splitlines()
        if len(lic_lines) < 15:
            findings.append(
                Finding(
                    "C5",
                    "C5_STUB_LICENSE",
                    "WARN",
                    license_candidates[0],
                    1,
                    f"Short license stub ({len(lic_lines)} lines < 15)",
                )
            )

    # Rule: README certifies_zero_unknowns / explicit unknowns disclosure
    readme_rel = next((n for n in ("README.md", "readme.md") if n in rel_names), None)
    readme_text = ""
    if readme_rel:
        readme_text = (root_path / readme_rel).read_text(encoding="utf-8", errors="replace")
        has_czu = "certifies_zero_unknowns" in readme_text
        has_lim = bool(re.search(r"\b(?:limitations|what this .* does not claim|unknowns|falsif)", readme_text, re.I))
        if not has_czu and not has_lim:
            findings.append(
                Finding(
                    "C2",
                    "C2_MISSING_UNKNOWNS_DISCLOSURE",
                    "WARN",
                    readme_rel,
                    1,
                    "README omits certifies_zero_unknowns and explicit limitations/unknowns section",
                )
            )

    # Per-file mechanical checks
    files_scanned = 0
    for p in files:
        rel = str(p.relative_to(root_path))
        if p.suffix.lower() not in _TEXT_EXTS and p.name not in ("LICENSE", "Makefile", "Dockerfile"):
            continue
        if p.stat().st_size > 2_000_000:
            continue
        files_scanned += 1
        text = p.read_text(encoding="utf-8", errors="replace")
        if p.suffix.lower() == ".py":
            _scan_python_ast(rel, text, findings)

        is_readme = rel.lower() in ("readme.md", "centaur.md", "agent.md")
        is_json = p.suffix.lower() == ".json"
        is_frozen_prereg = "prereg" in rel.lower() and is_json

        for idx, line in enumerate(text.splitlines(), start=1):
            # Secret literal scan
            if _SECRET_LITERAL_RE.search(line) and not _is_test_or_scanner_line(rel, line):
                findings.append(Finding("C5", "C5_SECRET_LITERAL", "FAIL", rel, idx, line.strip()[:120]))

            # User home path leak scan (skipping generic placeholders & scanner regexes)
            if not _is_test_or_scanner_line(rel, line):
                for m in _HOME_PATH_RE.finditer(line):
                    user_tok = m.group(1).lower()
                    if user_tok not in _GENERIC_USER_PLACEHOLDERS:
                        findings.append(Finding("C5", "C5_HOME_PATH_LEAK", "FAIL", rel, idx, line.strip()[:140]))
                        break

                # Internal /mnt/nvme or /mnt/storage path leak in non-frozen files
                if not is_frozen_prereg and _INTERNAL_MOUNT_RE.search(line):
                    findings.append(Finding("C5", "C5_INTERNAL_MOUNT_LEAK", "WARN", rel, idx, line.strip()[:140]))

            # Exact zero p-value JSON rounding bug
            if is_json and _EXACT_ZERO_P_RE.search(line):
                findings.append(Finding("C1", "C1_EXACT_ZERO_P_ROUNDING", "FAIL", rel, idx, line.strip()[:140]))

            # Promotional hype words in primary docs (excluding verbatim fieldnote archives)
            if is_readme and "fieldnote" not in rel.lower():
                if _HYPE_RE.search(line):
                    findings.append(Finding("C4", "C4_HYPE_ADJECTIVE", "WARN", rel, idx, line.strip()[:140]))

    wall_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    fail_n = sum(1 for f in findings if f.severity == "FAIL")
    warn_n = sum(1 for f in findings if f.severity == "WARN")
    overall = "FAIL" if fail_n > 0 else ("WARN" if warn_n > 0 else "PASS")
    return {
        "schema": FILTER_SCHEMA,
        "certifies_zero_unknowns": False,
        "files_scanned": files_scanned,
        "wall_ms": wall_ms,
        "overall": overall,
        "fail_count": fail_n,
        "warn_count": warn_n,
        "total_findings": len(findings),
        "rule_counts": _count_rules(findings),
        "findings": [f.to_dict() for f in findings],
    }


def _count_rules(findings: list[Finding]) -> dict[str, int]:
    out: dict[str, int] = {}
    for f in findings:
        out[f.rule_id] = out.get(f.rule_id, 0) + 1
    return dict(sorted(out.items()))


def naive_grep_baseline_dir(root: str | pathlib.Path) -> dict[str, Any]:
    """Simple keyword-grep baseline for honest head-to-head comparison against k=0 AST filter."""
    t0 = time.perf_counter()
    root_path = pathlib.Path(root).resolve()
    hits = 0
    for p in _iter_repo_files(root_path):
        if p.suffix.lower() not in _TEXT_EXTS or p.stat().st_size > 2_000_000:
            continue
        txt = p.read_text(encoding="utf-8", errors="replace")
        for kw in _NAIVE_KEYWORDS:
            if kw in txt:
                hits += 1
    return {
        "hits": hits,
        "flagged": hits > 0,
        "wall_ms": round((time.perf_counter() - t0) * 1000.0, 3),
    }


def scan_git_revision(repo_path: str | pathlib.Path, rev: str) -> dict[str, Any]:
    """Materialize a read-only git archive of `rev` into a temp dir and scan it cleanly."""
    repo = pathlib.Path(repo_path).resolve()
    with tempfile.TemporaryDirectory(prefix="atlas_crap_rev_") as tmp:
        with subprocess.Popen(
            ["git", "-C", str(repo), "archive", "--format=tar", rev],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        ) as tar_proc:
            extract = subprocess.run(
                ["tar", "-xf", "-", "-C", tmp],
                stdin=tar_proc.stdout,
                capture_output=True,
                check=False,
            )
            assert tar_proc.stdout is not None
            tar_proc.stdout.close()
            err = tar_proc.stderr.read().decode("utf-8", errors="replace") if tar_proc.stderr else ""
            tar_rc = tar_proc.wait()
        if tar_rc != 0 or extract.returncode != 0:
            raise RuntimeError(f"git archive failed for {repo}@{rev}: rc={tar_rc}/{extract.returncode} {err}")
        report = scan_directory(tmp)
        baseline = naive_grep_baseline_dir(tmp)
        report["rev"] = rev
        report["naive_baseline"] = baseline
        return report
