"""Paired (Before=CRAP, After=CLEAN) Monkey-Crap Delta corpus & held-out falsification evaluator.

Enforces strict repo-level DEV vs HELD_OUT splits so rule calibration never
touches held-out test repositories. Quantifies both:
  1. k=0 mechanical detection recall & #1351d false-kill rate on clean commits;
  2. The empirical Mechanical vs Semantic Frontier (defects that genuinely
     require semantic claim-vs-code cross-checking beyond k=0 AST/regex).
"""

from __future__ import annotations

import dataclasses
import json
import pathlib
import subprocess
from typing import Any

from .crap_filter import scan_git_revision

BENCHMARK_SCHEMA = "atlas_monkey_crap_delta_benchmark/v1"
DEV_WAVES = frozenset({"W1A", "W1B", "W2A"})


@dataclasses.dataclass(frozen=True)
class PairedRepoRecord:
    repo: str
    wave: str
    split: str
    local_path: str
    old_sha: str
    new_sha: str
    reaudit_id: str
    prior_fail_count: int
    prior_warn_count: int
    after_fail_count: int
    after_warn_count: int
    prior_fail_checks: tuple[str, ...]


def load_paired_records_from_audit_dir(audit_dir: str | pathlib.Path) -> list[PairedRepoRecord]:
    """Load verified (Before, After) pairs from sealed wave_W* and reaudit_RA* JSON files."""
    aud = pathlib.Path(audit_dir).resolve()
    init_map: dict[str, tuple[str, dict[str, Any]]] = {}
    for wf in sorted(aud.glob("wave_W*_result.json")):
        w = json.loads(wf.read_text(encoding="utf-8"))
        wid = str(w.get("wave_id", ""))
        for r in w.get("repos_audited", []):
            init_map[r["repo"]] = (wid, r)

    records: list[PairedRepoRecord] = []
    seen: set[str] = set()
    for raf in sorted(aud.glob("reaudit_RA*_result.json")):
        ra = json.loads(raf.read_text(encoding="utf-8"))
        raid = str(ra.get("reaudit_id", ""))
        for r in ra.get("repos", []):
            name = r["repo"]
            if name in seen or not r.get("push_cleared"):
                continue
            if name not in init_map:
                continue
            wid, orig = init_map[name]
            src = str(orig.get("source", ""))
            if not src.startswith("local:"):
                continue
            lpath = src[len("local:") :]
            if not (pathlib.Path(lpath) / ".git").exists():
                continue
            old_sha = str(orig.get("commit_sha", ""))
            if not old_sha:
                continue
            # Resolve current clean HEAD commit after verified push
            head_res = subprocess.run(
                ["git", "-C", lpath, "rev-parse", "HEAD"],
                capture_output=True,
                text=True,
                check=False,
            )
            if head_res.returncode != 0:
                continue
            new_sha = head_res.stdout.strip()
            if old_sha == new_sha:
                continue
            # Verify old_sha exists in local git object DB
            chk = subprocess.run(
                ["git", "-C", lpath, "cat-file", "-e", f"{old_sha}^{{commit}}"],
                capture_output=True,
                check=False,
            )
            if chk.returncode != 0:
                continue

            bf = [f for f in orig.get("concrete_findings", []) if f.get("severity") == "FAIL"]
            bw = [f for f in orig.get("concrete_findings", []) if f.get("severity") == "WARN"]
            nf = [f for f in r.get("new_findings", []) if f.get("severity") == "FAIL"]
            nw = [f for f in r.get("new_findings", []) if f.get("severity") == "WARN"]
            if not bf and not bw:
                continue

            split = "DEV" if wid in DEV_WAVES else "HELD_OUT"
            seen.add(name)
            records.append(
                PairedRepoRecord(
                    repo=name,
                    wave=wid,
                    split=split,
                    local_path=lpath,
                    old_sha=old_sha,
                    new_sha=new_sha,
                    reaudit_id=raid,
                    prior_fail_count=len(bf),
                    prior_warn_count=len(bw),
                    after_fail_count=len(nf),
                    after_warn_count=len(nw),
                    prior_fail_checks=tuple(sorted({str(f.get("check", "?")) for f in bf})),
                )
            )
    return sorted(records, key=lambda x: (x.split, x.wave, x.repo))


def _summarize_split(rows: list[dict[str, Any]]) -> dict[str, Any]:
    n = len(rows)
    if n == 0:
        return {"n_repos": 0}
    fail_repos = [r for r in rows if r["prior_fail_count"] > 0]
    n_fail_repos = len(fail_repos)

    # k=0 detector: positive signal = either FAIL or WARN flagged, or strict delta (before > after)
    before_any = sum(1 for r in rows if r["k0_before_total"] > 0)
    after_any = sum(1 for r in rows if r["k0_after_total"] > 0)
    before_fail_flagged = sum(1 for r in fail_repos if r["k0_before_fail"] > 0)
    after_fail_flagged = sum(1 for r in rows if r["k0_after_fail"] > 0)
    strict_reduction = sum(1 for r in rows if r["k0_delta_total"] > 0)
    regression_count = sum(1 for r in rows if r["k0_delta_total"] < 0)

    naive_before = sum(1 for r in rows if r["naive_before_flagged"])
    naive_after = sum(1 for r in rows if r["naive_after_flagged"])
    naive_reduction = sum(1 for r in rows if r["naive_before_hits"] > r["naive_after_hits"])

    mean_ms = round(sum(r["k0_before_ms"] + r["k0_after_ms"] for r in rows) / (2.0 * n), 3)
    max_ms = round(max(max(r["k0_before_ms"], r["k0_after_ms"]) for r in rows), 3)

    # Mechanical vs semantic frontier on repos that had blind-audit FAILs
    mech_caught = sum(1 for r in fail_repos if r["k0_before_total"] > r["k0_after_total"] or r["k0_before_fail"] > 0)
    semantic_only = n_fail_repos - mech_caught

    return {
        "n_repos": n,
        "n_prior_fail_repos": n_fail_repos,
        "blind_audit_fails_before": sum(r["prior_fail_count"] for r in rows),
        "blind_audit_fails_after": sum(r["after_fail_count"] for r in rows),
        "k0_before_any_rate": round(before_any / n, 4),
        "k0_after_any_rate": round(after_any / n, 4),
        "k0_fail_recall_on_prior_fail_repos": round(before_fail_flagged / max(1, n_fail_repos), 4),
        "k0_false_fail_rate_on_clean_after": round(after_fail_flagged / n, 4),
        "k0_strict_delta_positive_rate": round(strict_reduction / n, 4),
        "k0_regressions_after_gt_before": regression_count,
        "mechanical_vs_semantic_frontier": {
            "k0_mechanical_detected_fail_repos": mech_caught,
            "semantic_only_fail_repos": semantic_only,
            "mechanical_share": round(mech_caught / max(1, n_fail_repos), 4),
            "semantic_frontier_share": round(semantic_only / max(1, n_fail_repos), 4),
        },
        "naive_grep_baseline": {
            "before_flagged_rate": round(naive_before / n, 4),
            "after_flagged_rate_fpr": round(naive_after / n, 4),
            "strict_hit_reduction_rate": round(naive_reduction / n, 4),
        },
        "k0_mean_wall_ms": mean_ms,
        "k0_max_wall_ms": max_ms,
    }


def evaluate_paired_repos(records: list[PairedRepoRecord]) -> dict[str, Any]:
    """Run k=0 filter & naive baseline across every (old_sha, new_sha) pair without touching live worktrees."""
    rows: list[dict[str, Any]] = []
    for rec in records:
        before = scan_git_revision(rec.local_path, rec.old_sha)
        after = scan_git_revision(rec.local_path, rec.new_sha)
        nb = before["naive_baseline"]
        na = after["naive_baseline"]
        rows.append(
            {
                "repo": rec.repo,
                "wave": rec.wave,
                "split": rec.split,
                "reaudit_id": rec.reaudit_id,
                "old_sha": rec.old_sha[:12],
                "new_sha": rec.new_sha[:12],
                "prior_fail_count": rec.prior_fail_count,
                "prior_warn_count": rec.prior_warn_count,
                "after_fail_count": rec.after_fail_count,
                "after_warn_count": rec.after_warn_count,
                "prior_fail_checks": list(rec.prior_fail_checks),
                "k0_before_fail": before["fail_count"],
                "k0_before_warn": before["warn_count"],
                "k0_before_total": before["total_findings"],
                "k0_after_fail": after["fail_count"],
                "k0_after_warn": after["warn_count"],
                "k0_after_total": after["total_findings"],
                "k0_delta_total": before["total_findings"] - after["total_findings"],
                "k0_before_rules": before["rule_counts"],
                "k0_after_rules": after["rule_counts"],
                "k0_before_ms": before["wall_ms"],
                "k0_after_ms": after["wall_ms"],
                "naive_before_hits": nb["hits"],
                "naive_after_hits": na["hits"],
                "naive_before_flagged": nb["flagged"],
                "naive_after_flagged": na["flagged"],
            }
        )

    dev_rows = [r for r in rows if r["split"] == "DEV"]
    held_rows = [r for r in rows if r["split"] == "HELD_OUT"]
    all_sum = _summarize_split(rows)
    dev_sum = _summarize_split(dev_rows)
    held_sum = _summarize_split(held_rows)

    # Pre-registered quantitative kill predicates evaluated honestly on HELD_OUT split
    held_fpr = held_sum.get("k0_false_fail_rate_on_clean_after", 1.0)
    naive_fpr = held_sum.get("naive_grep_baseline", {}).get("after_flagged_rate_fpr", 1.0)
    held_max_ms = held_sum.get("k0_max_wall_ms", 99999.0)
    held_reg = held_sum.get("k0_regressions_after_gt_before", 999)

    kill_predicates = {
        "K1_LOW_FALSE_FAIL_ON_CLEAN_HELD_OUT": {
            "threshold": "k0_false_fail_rate_on_clean_after <= 0.10",
            "measured": held_fpr,
            "verdict": "PASS" if held_fpr <= 0.10 else "FAIL",
        },
        "K2_BEATS_NAIVE_GREP_FPR_ON_HELD_OUT": {
            "threshold": "k0_false_fail_rate_on_clean_after < naive_after_flagged_rate_fpr",
            "measured": {"k0_fpr": held_fpr, "naive_fpr": naive_fpr},
            "verdict": "PASS" if held_fpr < naive_fpr else "FAIL",
        },
        "K3_ZERO_MONOTONIC_REGRESSIONS_ON_HELD_OUT": {
            "threshold": "k0_regressions_after_gt_before == 0",
            "measured": held_reg,
            "verdict": "PASS" if held_reg == 0 else "FAIL",
        },
        "K4_SUB_SECOND_K0_COST_BOUND": {
            "threshold": "k0_max_wall_ms < 1000.0 ms per repo",
            "measured": held_max_ms,
            "verdict": "PASS" if held_max_ms < 1000.0 else "FAIL",
        },
    }

    return {
        "schema": BENCHMARK_SCHEMA,
        "certifies_zero_unknowns": False,
        "split_rule": "Strict repo-level split: DEV = W1A+W1B+W2A; HELD_OUT = W2B+W3A+... (zero shared repos).",
        "summary_all": all_sum,
        "summary_dev": dev_sum,
        "summary_held_out": held_sum,
        "kill_predicates": kill_predicates,
        "repos": rows,
    }
