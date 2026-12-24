"""Command-line interface for atlas-crap-delta-kit (pure Python stdlib)."""

from __future__ import annotations

import argparse
import json
import pathlib
import sys

from .ast_sieve import sieve_directory
from .crap_filter import scan_directory
from .crap_generator import evaluate_detector_on_mutations
from .delta_corpus import evaluate_paired_repos, load_paired_records_from_audit_dir
from .three_checkpoint import compile_three_checkpoint_report


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="atlas-crap-delta",
        description="From-zero k=0 PVF-World crap filter, T0/T1 pre-LLM AST sieve, paired delta evaluator, and reversed-diff mutation generator.",
    )
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_scan = sub.add_parser("scan", help="Run k=0 mechanical PVF-World filter on a directory.")
    p_scan.add_argument("path", type=pathlib.Path)
    p_scan.add_argument("--strict-fail", action="store_true", help="Exit 1 if any FAIL finding is emitted.")

    p_sieve = sub.add_parser("sieve", help="Run T0/T1 pre-LLM AST comment/docstring strip + exact/alpha dedup + 1-of-N drift sieve.")
    p_sieve.add_argument("path", type=pathlib.Path)
    p_sieve.add_argument("--min-nodes", type=int, default=25)
    p_sieve.add_argument("--no-alpha", action="store_true")
    p_sieve.add_argument("--emit-stripped", type=pathlib.Path, default=None)
    p_sieve.add_argument("--out", type=pathlib.Path, default=None)

    p_bench = sub.add_parser("benchmark", help="Evaluate Before->After paired repo delta across DEV and HELD_OUT splits.")
    p_bench.add_argument("--audit-dir", type=pathlib.Path, required=True)
    p_bench.add_argument("--out", type=pathlib.Path, default=None)

    p_3ckpt = sub.add_parser("three-checkpoint", help="Compile 3-checkpoint (t0->t1->t2) org-wide empirical delta report across D1..D9.")
    p_3ckpt.add_argument("--audit-dir", type=pathlib.Path, required=True)
    p_3ckpt.add_argument("--out", type=pathlib.Path, default=None)

    p_mut = sub.add_parser("mutate", help="Run reversed-diff real-history mutation test (new_sha -> old_sha) in sandbox.")
    p_mut.add_argument("--repo", type=pathlib.Path, required=True)
    p_mut.add_argument("--old-sha", required=True)
    p_mut.add_argument("--new-sha", required=True)
    p_mut.add_argument("--max-cases", type=int, default=8)

    args = ap.parse_args(argv)

    if args.cmd == "scan":
        rep = scan_directory(args.path)
        print(json.dumps(rep, indent=2))
        return 1 if (args.strict_fail and rep["fail_count"] > 0) else 0

    if args.cmd == "sieve":
        rep = sieve_directory(
            args.path,
            min_ast_nodes=args.min_nodes,
            emit_stripped_dir=args.emit_stripped,
            compute_alpha=not args.no_alpha,
        )
        txt = json.dumps(rep, indent=2) + "\n"
        if args.out is not None:
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(txt, encoding="utf-8")
        print(txt)
        return 0

    if args.cmd == "benchmark":
        recs = load_paired_records_from_audit_dir(args.audit_dir)
        rep = evaluate_paired_repos(recs)
        txt = json.dumps(rep, indent=2) + "\n"
        if args.out is not None:
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(txt, encoding="utf-8")
        print(txt)
        return 0

    if args.cmd == "three-checkpoint":
        rep = compile_three_checkpoint_report(args.audit_dir)
        txt = json.dumps(rep, indent=2) + "\n"
        if args.out is not None:
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(txt, encoding="utf-8")
        print(txt)
        return 0

    if args.cmd == "mutate":
        rep = evaluate_detector_on_mutations(args.repo, args.old_sha, args.new_sha, max_cases=args.max_cases)
        print(json.dumps(rep, indent=2))
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
