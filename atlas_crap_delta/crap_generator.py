"""Real-history Reversed-Diff Crap Mutation Generator (DeMillo, Lipton & Sayward 1978).

Turns verified clean remediations (`old_sha -> new_sha`) in reverse
(`new_sha -> old_sha`) into isolated, sandboxed, real-world adversarial
mutations to stress-test and falsify any candidate crap detector or CI hook.
Never modifies live repositories.
"""

from __future__ import annotations

import dataclasses
import pathlib
import subprocess
import tempfile
import time
from typing import Any, Callable

from .crap_filter import scan_directory

GENERATOR_SCHEMA = "atlas_crap_mutation_generator_report/v1"


@dataclasses.dataclass(frozen=True)
class MutationCase:
    repo: str
    old_sha: str
    new_sha: str
    rel_path: str
    mutation_kind: str  # "revert_modified_file" | "delete_added_file"
    bytes_delta: int

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


def extract_reversed_mutations(
    repo_path: str | pathlib.Path,
    old_sha: str,
    new_sha: str,
    repo_name: str = "",
    max_cases: int = 8,
) -> list[MutationCase]:
    """List concrete per-file reversed mutations (`new_sha -> old_sha`) without modifying disk."""
    repo = pathlib.Path(repo_path).resolve()
    name = repo_name or repo.name
    res = subprocess.run(
        ["git", "-C", str(repo), "diff", "--name-status", new_sha, old_sha],
        capture_output=True,
        text=True,
        check=True,
    )
    cases: list[MutationCase] = []
    for line in res.stdout.splitlines():
        if not line.strip():
            continue
        parts = line.split("\t")
        status = parts[0]
        rel = parts[-1]
        # Skip checksum manifests and binary media when generating targeted code/doc crap mutations
        if rel.endswith(("SHA256SUMS.txt", ".png", ".jpg", ".wav", ".pdf", ".npz")):
            continue
        if status.startswith("M"):
            kind = "revert_modified_file"
            b_new = _git_blob_len(repo, new_sha, rel)
            b_old = _git_blob_len(repo, old_sha, rel)
            delta = b_old - b_new
        elif status.startswith("D"):
            # File existed in clean new_sha (e.g., LICENSE or ACKNOWLEDGEMENTS.md) and was missing in old_sha
            kind = "delete_added_file"
            delta = -_git_blob_len(repo, new_sha, rel)
        else:
            continue
        cases.append(MutationCase(name, old_sha[:12], new_sha[:12], rel, kind, delta))
        if len(cases) >= max_cases:
            break
    return cases


def _git_blob_len(repo: pathlib.Path, rev: str, rel: str) -> int:
    res = subprocess.run(
        ["git", "-C", str(repo), "cat-file", "-s", f"{rev}:{rel}"],
        capture_output=True,
        text=True,
        check=False,
    )
    return int(res.stdout.strip()) if res.returncode == 0 and res.stdout.strip().isdigit() else 0


def _git_blob_bytes(repo: pathlib.Path, rev: str, rel: str) -> bytes:
    res = subprocess.run(
        ["git", "-C", str(repo), "show", f"{rev}:{rel}"],
        capture_output=True,
        check=True,
    )
    return res.stdout


def evaluate_detector_on_mutations(
    repo_path: str | pathlib.Path,
    old_sha: str,
    new_sha: str,
    repo_name: str = "",
    detector: Callable[[pathlib.Path], dict[str, Any]] = scan_directory,
    max_cases: int = 8,
) -> dict[str, Any]:
    """Inject each reversed real-history mutation one-by-one into a sandboxed copy of `new_sha` and score detector sensitivity."""
    t0 = time.perf_counter()
    repo = pathlib.Path(repo_path).resolve()
    name = repo_name or repo.name
    cases = extract_reversed_mutations(repo, old_sha, new_sha, repo_name=name, max_cases=max_cases)

    with tempfile.TemporaryDirectory(prefix="atlas_crap_mut_") as tmp:
        tmp_path = pathlib.Path(tmp)
        with subprocess.Popen(
            ["git", "-C", str(repo), "archive", "--format=tar", new_sha],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        ) as tar_proc:
            subprocess.run(["tar", "-xf", "-", "-C", str(tmp_path)], stdin=tar_proc.stdout, check=True)
            assert tar_proc.stdout is not None
            tar_proc.stdout.close()
            if tar_proc.stderr is not None:
                tar_proc.stderr.close()
            if tar_proc.wait() != 0:
                raise RuntimeError(f"git archive failed for {repo}@{new_sha}")

        clean_report = detector(tmp_path)
        clean_total = int(clean_report["total_findings"])
        clean_fail = int(clean_report["fail_count"])

        results: list[dict[str, Any]] = []
        killed = 0
        for case in cases:
            target = tmp_path / case.rel_path
            orig_bytes = target.read_bytes() if target.exists() else None
            try:
                if case.mutation_kind == "delete_added_file":
                    if target.exists():
                        target.unlink()
                else:
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(_git_blob_bytes(repo, old_sha, case.rel_path))
                mut_report = detector(tmp_path)
                mut_total = int(mut_report["total_findings"])
                mut_fail = int(mut_report["fail_count"])
                detected = (mut_total > clean_total) or (mut_fail > clean_fail)
                if detected:
                    killed += 1
                results.append(
                    {
                        **case.to_dict(),
                        "clean_total": clean_total,
                        "mutated_total": mut_total,
                        "delta_findings": mut_total - clean_total,
                        "detected_by_k0": detected,
                        "new_rules": sorted(
                            set(mut_report.get("rule_counts", {}).keys())
                            - set(clean_report.get("rule_counts", {}).keys())
                        ),
                    }
                )
            finally:
                # Always restore exact clean bytes before next mutation
                if orig_bytes is None:
                    if target.exists():
                        target.unlink()
                else:
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(orig_bytes)

    return {
        "schema": GENERATOR_SCHEMA,
        "certifies_zero_unknowns": False,
        "repo": name,
        "old_sha": old_sha[:12],
        "new_sha": new_sha[:12],
        "clean_control": {"overall": clean_report["overall"], "fail_count": clean_fail, "total_findings": clean_total},
        "mutations_tested": len(results),
        "mutations_killed_by_k0": killed,
        "k0_mutation_kill_rate": round(killed / max(1, len(results)), 4),
        "semantic_escaped_mutations": len(results) - killed,
        "wall_ms": round((time.perf_counter() - t0) * 1000.0, 3),
        "cases": results,
    }
