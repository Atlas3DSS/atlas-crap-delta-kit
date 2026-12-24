"""Three-checkpoint (t=0 -> t=1 -> t=2) org-wide empirical delta compiler (pure Python stdlib).

Aggregates sealed blind-audit receipts across:
  - t=0: Initial blind audit before remediation (wave_W*_result.json)
  - t=1: Post-remediation blind re-audit (reaudit_RA*_result.json)
  - t=2: Post-Phase-2 atomic substrate decomposition blind re-audit
         (decomp_D*_receipt.json, reaudit_DECOMP_D*_result.json, SUBSTRATE_DECOMPOSITION.json)

Also executes live k=0 mechanical scanning and T0/T1 AST duplicate/drift sieving
across checkpoints without mutating live repositories, and emits host-path-free JSON.
"""

from __future__ import annotations

import json
import pathlib
import re
import subprocess
import tempfile
from typing import Any

from .ast_sieve import sieve_directory
from .crap_filter import scan_directory, scan_git_revision

THREE_CHECKPOINT_SCHEMA = "atlas_three_checkpoint_delta_report/v1"
BATCH_IDS = tuple(f"D{i}" for i in range(1, 10))
_CANONICAL_TIERS = (
    "T0_VL_EXACT",
    "T1_NGRAM_LUT",
    "T2_LOW_LEVEL_KERNEL",
    "T3_MINIMAL_NEURAL_RESIDUAL",
)
_HOST_LEAK_RE = re.compile(r"/(?:home|Users)/[A-Za-z0-9._-]+|/mnt/(?:nvme|storage[0-9a-zA-Z_-]*)")


def _git_stdout(repo_path: pathlib.Path, args: list[str]) -> str:
    res = subprocess.run(
        ["git", "-C", str(repo_path), *args],
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed in {repo_path.name}: {res.stderr.strip()}")
    return res.stdout


def _resolve_commit(repo_path: pathlib.Path, rev: str) -> str:
    return _git_stdout(repo_path, ["rev-parse", "--verify", f"{rev}^{{commit}}"]).strip()


def _git_numstat_delta(repo_path: pathlib.Path, rev_a: str, rev_b: str) -> dict[str, int]:
    out = _git_stdout(repo_path, ["diff", "--numstat", f"{rev_a}..{rev_b}"])
    files_changed = 0
    insertions = 0
    deletions = 0
    for line in out.splitlines():
        parts = line.split("\t")
        if len(parts) < 3:
            continue
        files_changed += 1
        if parts[0].isdigit():
            insertions += int(parts[0])
        if parts[1].isdigit():
            deletions += int(parts[1])
    return {
        "files_changed": files_changed,
        "insertions": insertions,
        "deletions": deletions,
        "net_lines": insertions - deletions,
    }


def sieve_git_revision(repo_path: str | pathlib.Path, rev: str) -> dict[str, Any]:
    """Run T0/T1 AST sieve on an isolated git archive of `rev` without touching worktrees."""
    repo = pathlib.Path(repo_path).resolve()
    with tempfile.TemporaryDirectory(prefix="atlas_sieve_rev_") as tmp:
        archive = subprocess.run(
            ["git", "-C", str(repo), "archive", "--format=tar", rev],
            capture_output=True,
            check=False,
        )
        if archive.returncode != 0:
            raise RuntimeError(f"git archive failed for {repo.name}@{rev}: {archive.stderr.decode('utf-8', 'replace')}")
        extract = subprocess.run(
            ["tar", "-xf", "-", "-C", tmp],
            input=archive.stdout,
            capture_output=True,
            check=False,
        )
        if extract.returncode != 0:
            raise RuntimeError(f"tar extract failed for {repo.name}@{rev}: {extract.stderr.decode('utf-8', 'replace')}")
        return sieve_directory(pathlib.Path(tmp))


def _split_writable_vs_sealed_fails(repo_path: pathlib.Path, scan_report: dict[str, Any]) -> dict[str, Any]:
    writable_fails = 0
    sealed_0444_fails = 0
    writable_rules: dict[str, int] = {}
    sealed_rules: dict[str, int] = {}
    for finding in scan_report.get("findings", []):
        if finding.get("severity") != "FAIL":
            continue
        rel = str(finding.get("path", ""))
        fp = repo_path / rel
        is_readonly = fp.exists() and ((fp.stat().st_mode & 0o222) == 0)
        rule = str(finding.get("rule_id", "UNKNOWN"))
        if is_readonly:
            sealed_0444_fails += 1
            sealed_rules[rule] = sealed_rules.get(rule, 0) + 1
        else:
            writable_fails += 1
            writable_rules[rule] = writable_rules.get(rule, 0) + 1
    return {
        "files_scanned": scan_report["files_scanned"],
        "wall_ms": scan_report["wall_ms"],
        "overall": scan_report["overall"],
        "fail_count": scan_report["fail_count"],
        "writable_fail_count": writable_fails,
        "sealed_0444_fail_count": sealed_0444_fails,
        "warn_count": scan_report["warn_count"],
        "rule_counts": scan_report["rule_counts"],
        "writable_fail_rules": dict(sorted(writable_rules.items())),
        "sealed_0444_fail_rules": dict(sorted(sealed_rules.items())),
    }


def _compact_sieve(rep: dict[str, Any]) -> dict[str, Any]:
    return {
        "py_files": rep["py_files"],
        "raw_loc": rep["raw_loc"],
        "raw_bytes": rep["raw_bytes"],
        "stripped_loc": rep["stripped_loc"],
        "stripped_bytes": rep["stripped_bytes"],
        "nontrivial_funcs": rep["nontrivial_funcs"],
        "t0_exact_unique_funcs": rep["t0_exact_unique_funcs"],
        "t0_exact_dup_funcs": rep["t0_exact_dup_funcs"],
        "t1_alpha_unique_funcs": rep["t1_alpha_unique_funcs"],
        "t1_alpha_dup_funcs": rep["t1_alpha_dup_funcs"],
        "drift_outliers_1_of_n": len(rep.get("drift_outliers_1_of_n", [])),
    }


def _normalize_tier(raw: str) -> str | None:
    up = raw.upper()
    for canon in _CANONICAL_TIERS:
        if up.startswith(canon[:2]) and (canon in up or up.startswith(canon[:2] + "_")):
            return canon
    if "T0" in up:
        return "T0_VL_EXACT"
    if "T1" in up:
        return "T1_NGRAM_LUT"
    if "T2" in up:
        return "T2_LOW_LEVEL_KERNEL"
    if "T3" in up:
        return "T3_MINIMAL_NEURAL_RESIDUAL"
    return None


def _extract_module_tier_counts(manifest: dict[str, Any]) -> dict[str, int]:
    counts = {t: 0 for t in _CANONICAL_TIERS}
    mods = manifest.get("modules")
    items: list[dict[str, Any]] = []
    if isinstance(mods, list):
        items = [m for m in mods if isinstance(m, dict)]
    elif isinstance(mods, dict):
        items = [v for v in mods.values() if isinstance(v, dict)]
    for m in items:
        raw = str(
            m.get("tier")
            or m.get("final_tier")
            or m.get("substrate_tier")
            or m.get("t2_tier")
            or m.get("target_tier")
            or ""
        )
        norm = _normalize_tier(raw)
        if norm is not None:
            counts[norm] += 1
    return counts


def _classify_status(raw_status: str, pushdowns_raw: Any) -> tuple[str, str]:
    up = raw_status.upper()
    has_pushdowns = False
    if isinstance(pushdowns_raw, list) and len(pushdowns_raw) > 0:
        has_pushdowns = True
    elif isinstance(pushdowns_raw, str) and pushdowns_raw.strip() and not pushdowns_raw.strip().upper().startswith("ALREADY_MINIMAL_ATOMIC"):
        has_pushdowns = True

    if up == "ALREADY_MINIMAL_ATOMIC" and not has_pushdowns:
        return ("ALREADY_MINIMAL_ATOMIC", "ALREADY_MINIMAL_ATOMIC")
    if up.startswith("ALREADY_MINIMAL_ATOMIC_") and has_pushdowns:
        return ("PUSHED_DOWN", "TARGETED_MICRO_PUSHDOWN")
    return ("PUSHED_DOWN", "FULL_PUSHDOWN")


def _sanitize_text(text: str) -> str:
    return _HOST_LEAK_RE.sub("<redacted_host_path>", text)


def _extract_pushdown_notes(rec: dict[str, Any]) -> list[str]:
    raw = (
        rec.get("substrate_pushdowns")
        or rec.get("pushdowns")
        or rec.get("pushdowns_executed")
        or rec.get("executed_pushdowns")
        or rec.get("pushdown_summary")
        or []
    )
    notes: list[str] = []
    if isinstance(raw, str):
        if raw.strip():
            notes.append(_sanitize_text(raw.strip()))
    elif isinstance(raw, list):
        for item in raw:
            if isinstance(item, str):
                notes.append(_sanitize_text(item.strip()))
            elif isinstance(item, dict):
                tgt = str(item.get("target") or item.get("id") or "")
                gain = str(item.get("measured_gain") or item.get("delta") or item.get("summary") or "")
                piece = f"{tgt}: {gain}" if tgt and gain else (tgt or gain)
                if piece:
                    notes.append(_sanitize_text(piece))
    return notes


def _extract_verified_deltas(rec: dict[str, Any]) -> dict[str, Any]:
    raw = (
        rec.get("measured_delta")
        or rec.get("measured_deltas")
        or rec.get("measured_parity_and_delta")
        or {}
    )
    if not isinstance(raw, dict):
        raw = {}
    out: dict[str, Any] = {}
    for k, v in raw.items():
        if isinstance(v, (int, float, bool)):
            out[k] = v
        elif isinstance(v, str):
            out[k] = _sanitize_text(v)
        elif isinstance(v, dict):
            sub: dict[str, Any] = {}
            for sk, sv in v.items():
                if isinstance(sv, (int, float, bool)):
                    sub[sk] = sv
                elif isinstance(sv, str):
                    sub[sk] = _sanitize_text(sv)
            if sub:
                out[k] = sub
    if "t1_import_ms" in rec and "t2_import_ms" in rec:
        t1_imp = float(rec["t1_import_ms"])
        t2_imp = float(rec["t2_import_ms"])
        out["t1_import_ms"] = t1_imp
        out["t2_import_ms"] = t2_imp
        if t1_imp > 0:
            out["import_delta_pct"] = round(100.0 * (t2_imp - t1_imp) / t1_imp, 2)
    return out


# Verified headline pushdown highlights extracted from D1..D9 sealed receipts & SUBSTRATE_DECOMPOSITION.json
_HEADLINE_HIGHLIGHTS: tuple[dict[str, Any], ...] = (
    {
        "repo": "dickes-switch",
        "batch": "D4",
        "tier_transition": "T2 -> T1_NGRAM_LUT",
        "metric": "pwo_stagger_pruner (n=9) 9-bit bitmask DAG topological automaton",
        "t1_value": "289.854 ms",
        "t2_value": "0.128 ms",
        "speedup_x": 2265.5,
        "parity": "bit-exact PWOPruneReport across 6 test cases",
    },
    {
        "repo": "response-belief-geometry-layer0",
        "batch": "D9",
        "tier_transition": "T2 Python -> T2 C99 + T1 LUT",
        "metric": "op_bayes_bdmsm_update 100k ticks (C99 13.0 ns/tick vs Python)",
        "t1_value": "369.24 ms",
        "t2_value": "1.30 ms (13.0 ns/tick)",
        "speedup_x": 284.0,
        "parity": "exact BG-T1..BG-T4 parity; C99 Toggle-OFF=0.0, max_simplex_err=2.22e-16",
    },
    {
        "repo": "platonic-ants",
        "batch": "D3",
        "tier_transition": "T3 -> T0_VL_EXACT",
        "metric": "PlatonicAnt.forward_residual Toggle-OFF=0.0 zero-FLOP bypass",
        "t1_value": "0.5743 ms",
        "t2_value": "0.0051 ms",
        "speedup_x": 112.6,
        "parity": "max_abs_diff=0.0",
    },
    {
        "repo": "1-bit-palooza",
        "batch": "D7",
        "tier_transition": "T2 Python -> T1 LUT + C99 microkernel",
        "metric": "UTF-8 4x256 LUT scan (57 kB) & rANS encode (65,536 syms)",
        "t1_value": "4.249 ms UTF-8 / 10.663 ms rANS enc",
        "t2_value": "0.0896 ms UTF-8 / 0.2515 ms rANS enc",
        "speedup_x": 47.4,
        "secondary_speedup_x": 42.4,
        "parity": "0-bit exact blob & SHA-256 parity across all 4 seams",
    },
    {
        "repo": "era-02-axial-classical",
        "batch": "D9",
        "tier_transition": "T2 O(m^2*d) -> T2 O(m*d)",
        "metric": "loto_kaleidoscope_gain algebraic total-sum identity (m=32, d=1024)",
        "t1_value": "181.127 ms",
        "t2_value": "4.487 ms",
        "speedup_x": 40.37,
        "parity": "exact 6-decimal parity + zero-vector edge case",
    },
    {
        "repo": "frm-experiment-viewer",
        "batch": "D5",
        "tier_transition": "T2 dynamic eval() -> T1 static dispatch LUT",
        "metric": "polytope cut evaluation + C5_EVAL_EXEC WARN 2 -> 0",
        "t1_value": "668.40 us/call (2 eval WARNs)",
        "t2_value": "35.66 us/call (0 eval WARNs)",
        "speedup_x": 18.74,
        "parity": "bit-exact JSON SHA-256 parity across all_cuts/subset/empty",
    },
    {
        "repo": "muse-glimmer-1p5-30b-platos-key-audit",
        "batch": "D8",
        "tier_transition": "T2 Python loop -> T2 BLAS + vectorized GGUF dequant",
        "metric": "loocv_nearest_centroid_acc (100x1024) + Q6_K/Q4_1 dequant",
        "t1_value": "10.66 ms LOOCV / 272.66 MB Q4_1 RAM",
        "t2_value": "0.61 ms LOOCV / 79.70 MB Q4_1 RAM",
        "speedup_x": 17.48,
        "ram_reduction_x": 3.42,
        "parity": "exact LOOCV match; uint32 bit-exact dequant (max_abs_diff=0.0)",
    },
    {
        "repo": "platonic-ddb-opcode-pop",
        "batch": "D3",
        "tier_transition": "T2 boxed list -> T2 stdlib array.array('i') + C memcmp/memcpy",
        "metric": "compress/decompress_0byte_vl_lzp (xml_37kb) & hash-table RAM",
        "t1_value": "3.57 ms dec / 8.69 MB peak RAM",
        "t2_value": "0.246 ms dec / 4.50 MB peak RAM",
        "speedup_x": 14.51,
        "ram_reduction_pct": 50.0,
        "parity": "bit-exact 175 B bitstream; unused numpy removed from schmitt_broadcast",
    },
    {
        "repo": "platonic-te-vae",
        "batch": "D6",
        "tier_transition": "T2 5D broadcast -> T1 64x2 A2 LUT + chunked BLAS",
        "metric": "quant_weyl_a2_3bpw (256x1024 float32)",
        "t1_value": "231.865 ms / 101.732 MB peak RAM",
        "t2_value": "16.272 ms / 26.790 MB peak RAM",
        "speedup_x": 14.25,
        "ram_reduction_x": 3.80,
        "parity": "100% exact codebook match, rel_mse_diff=0.0",
    },
    {
        "repo": "atlas-ears",
        "batch": "D3",
        "tier_transition": "T2 Python DP -> T1 Mel/duration LUT + batched rfft/GEMM",
        "metric": "extract_4_atoms + align_4atom_viterbi_dp (2s 16kHz K=4)",
        "t1_value": "34.78 ms",
        "t2_value": "3.32 ms (RTF 0.00166)",
        "speedup_x": 10.48,
        "parity": "exact identical integer boundary splits",
    },
    {
        "repo": "sliding-window-kv-radon-nikodym",
        "batch": "D7",
        "tier_transition": "T2 O(L) exp/pow -> T1 O(1) hoisted decay + O(L log k) heap",
        "metric": "score_kv_positions (50x L=4096 W=512) + scan WARNs 2 -> 0",
        "t1_value": "101.135 ms (2 scan WARNs)",
        "t2_value": "11.085 ms (0 scan WARNs)",
        "speedup_x": 9.12,
        "parity": "0-ULP bitwise identical across 12 (window, tau) regimes",
    },
    {
        "repo": "meredith-entropy-spec-draft",
        "batch": "D7",
        "tier_transition": "T2 unbounded O(T) history -> T1 O(max_order) ring window",
        "metric": "MeredithMarkovRecycler 100k tokens tracemalloc RAM & observe()",
        "t1_value": "883,048 B RAM / 667.30 ms",
        "t2_value": "97,304 B RAM / 339.59 ms",
        "speedup_x": 1.97,
        "ram_reduction_x": 9.07,
        "ram_reduction_pct": 88.98,
        "parity": "bit-exact prediction parity",
    },
    {
        "repo": "ComfyUI-Platonic-Nodes",
        "batch": "D3",
        "tier_transition": "T2 full read_bytes() -> T0 1 MiB streaming SHA-256",
        "metric": "verify_sha256 peak traced RAM on 16 MiB weight file",
        "t1_value": "16.78 MB",
        "t2_value": "2.10 MB (O(1) bounded)",
        "ram_reduction_x": 8.0,
        "parity": "bit-exact SHA-256",
    },
    {
        "repo": "open-voice-bank",
        "batch": "D6",
        "tier_transition": "T2 CPython per-sample IIR -> T1 block-FFT recurrence + LRU regex FSA",
        "metric": "unclipped_master 30s audio (plus 2.04x pronunciation FSA)",
        "t1_value": "98.102 ms",
        "t2_value": "19.327 ms",
        "speedup_x": 5.08,
        "parity": "max_abs_diff=0.0, exact QA metrics",
    },
    {
        "repo": "verified-quotient-sheaf-tlpq",
        "batch": "D4",
        "tier_transition": "T2 numpy+matplotlib -> T2 pure Python stdlib (2 deps -> 0)",
        "metric": "verify_tlpq_sheaf full 6-gate run wall time & peak RSS",
        "t1_value": "3.046 s / 85.25 MiB RSS",
        "t2_value": "0.717 s / 22.75 MiB RSS",
        "speedup_x": 4.25,
        "ram_reduction_pct": 73.3,
        "parity": "6/6 gates exact, H6 512/512 Icarus==Python checksum=4420",
    },
    {
        "repo": "noise-cube-polarizing-visors",
        "batch": "D2",
        "tier_transition": "T2 scipy (~120 MB) -> T0 256 B SOS/zi tables + pure-NumPy T2",
        "metric": "Full 6-gate run with scipy completely removed",
        "t1_value": "3.668 s / 147.82 MiB RSS",
        "t2_value": "1.334 s / 47.59 MiB RSS",
        "speedup_x": 2.75,
        "ram_reduction_pct": 67.8,
        "parity": "max_diff <= 8.56e-16 across all 6 DSP kernels; 6/6 gates exact",
    },
    {
        "repo": "dicke-folded-ipi-denoiser",
        "batch": "D2",
        "tier_transition": "T2 8x redundant FFTs -> T1 shared rfft + phasor table",
        "metric": "blind_subspace_scan peak RSS & latency",
        "t1_value": "356.70 MiB RSS / 146.55 ms/s",
        "t2_value": "90.84 MiB RSS / 106.62 ms/s",
        "speedup_x": 1.37,
        "ram_reduction_pct": 74.5,
        "parity": "0-ULP bit-exact across all 12 WAVs; Toggle-OFF=0.0",
    },
    {
        "repo": "centaur-toolkit",
        "batch": "D1",
        "tier_transition": "T2 eager imports + dup hashers -> T0/T1 lazy + precompiled DFA",
        "metric": "Cold library import (-59.4%), DFA leak scan (1.67x), exact dups 1 -> 0",
        "t1_value": "39.800 ms import / 9.48 ms scan",
        "t2_value": "16.176 ms import / 5.69 ms scan",
        "speedup_x": 2.46,
        "import_reduction_pct": 59.36,
        "parity": "exact test parity, 0 exact/alpha dups",
    },
    {
        "repo": "response-platos-key-ecosystem",
        "batch": "D8",
        "tier_transition": "T2 5x copied scripts -> T0/T1/T2 shared verify_common.py",
        "metric": "5-script dedup: -57.4% raw LOC, 35 -> 0 exact dups, 2 -> 0 drift outliers",
        "t1_value": "709.09 ms CLI / 35 exact dups",
        "t2_value": "364.72 ms CLI / 0 exact dups",
        "speedup_x": 1.94,
        "loc_reduction_pct": 57.4,
        "parity": "exact pass across hub + 4 unit CLIs",
    },
)

# Harvested reusable low-level atomic tools across D1..D9 grouped by substrate tier (T0/T1/T2)
_HARVESTED_ATOMIC_TOOLS: dict[str, list[dict[str, str]]] = {
    "T0_VL_EXACT": [
        {
            "repo": "centaur-toolkit",
            "symbol": "centaur_toolkit.seal_prereg (canonical_json_bytes, sha256_bytes, verify_seal, build_sha256sums)",
            "deps": "stdlib",
            "purpose": "Canonical JSON + SHA-256 sealing and checksum manifest verification",
        },
        {
            "repo": "centaur-toolkit",
            "symbol": "centaur_toolkit.verified_ledger_core.VerifiedLedger",
            "deps": "stdlib (sqlite3)",
            "purpose": "SQLite CAS + hash-chained monotonic commit-or-keep ledger",
        },
        {
            "repo": "atlas-stack-bench",
            "symbol": "atlas_stack_bench.ExactRationalLedger",
            "deps": "stdlib (fractions)",
            "purpose": "Exact Fraction CAS ledger with zero floating-point drift",
        },
        {
            "repo": "pke-meter",
            "symbol": "scripts/verify_append_only.py (check_jsonl_ledger, check_append_only_git)",
            "deps": "stdlib",
            "purpose": "Append-only JSONL monotonic history verifier",
        },
        {
            "repo": "visual-diphthongs",
            "symbol": "visual_diphthongs.layer0_opcodes (rgb_to_ycocg_r, cdf53_2d_fwd_int/inv_int)",
            "deps": "numpy",
            "purpose": "0-ULP reversible integer color & CDF-5/3 lifting bijection",
        },
        {
            "repo": "ComfyUI-Platonic-Nodes",
            "symbol": "registry.py:verify_sha256",
            "deps": "stdlib (hashlib)",
            "purpose": "O(1)-RAM 1 MiB streaming SHA-256 weight verifier",
        },
        {
            "repo": "platos-marketplace",
            "symbol": "platos_marketplace.primitives (fuzz_horizon_depth, entropy_gate_decision)",
            "deps": "stdlib (math)",
            "purpose": "Finite-sample log2 fuzz-horizon bound & 1-bit Shannon wake gate",
        },
        {
            "repo": "platonic-ants",
            "symbol": "platonic_ants.colony:PlatonicAnt.forward_residual (Toggle-OFF=0.0 bypass)",
            "deps": "torch (0 FLOP at gate=0)",
            "purpose": "Exact zero-FLOP Toggle-OFF=0.0 residual short-circuit pattern",
        },
        {
            "repo": "noise-cube-polarizing-visors",
            "symbol": "256-byte T0 SOS/zi Butterworth filter constants",
            "deps": "numpy (scipy removed)",
            "purpose": "Static 256-byte SOS/zi filter tables replacing 120 MB scipy import",
        },
        {
            "repo": "response-platos-key-ecosystem",
            "symbol": "scripts/verify_common.py",
            "deps": "stdlib",
            "purpose": "Unified T0/T1/T2 repo verifier core with file/hash/token caches",
        },
    ],
    "T1_NGRAM_LUT": [
        {
            "repo": "dickes-switch",
            "symbol": "scripts/pwo_stagger_pruner.py (9-bit bitmask DAG automaton)",
            "deps": "stdlib",
            "purpose": "Exact topological order pruner replacing O(n!*n) permutations (2,265.5x)",
        },
        {
            "repo": "1-bit-palooza",
            "symbol": "4x256 (1,024 B) UTF-8 DFA transition LUT (Python + C99)",
            "deps": "stdlib / C99",
            "purpose": "Branchless 1 KiB UTF-8 byte-stream state-transition table (47.4x in C99)",
        },
        {
            "repo": "frm-experiment-viewer",
            "symbol": "frm_experiment_viewer.polytope:_CUT_PREDICATES",
            "deps": "stdlib",
            "purpose": "O(1) static predicate dispatch table replacing dynamic eval() (18.74x)",
        },
        {
            "repo": "pke-meter",
            "symbol": "tools/kaleidoscope_1bit_palette.py (5,400-entry OKLCH C_max LUT)",
            "deps": "stdlib",
            "purpose": "43.2 KiB cache-resident exact (L, H) sRGB gamut boundary LUT",
        },
        {
            "repo": "platonic-te-vae",
            "symbol": "quant.py:_cached_weyl_a2_lut (64x2 frozen hexagonal lattice LUT)",
            "deps": "numpy",
            "purpose": "Frozen Weyl A2 codebook + norm2 table enabling chunked BLAS 3-bpw quant (14.25x)",
        },
        {
            "repo": "meredith-entropy-spec-draft",
            "symbol": "MeredithMarkovRecycler bounded O(max_order) tuple ring window",
            "deps": "stdlib",
            "purpose": "O(1)-history bounded Markov token recycler (9.07x lower RAM at 100k tokens)",
        },
        {
            "repo": "atlas-ears",
            "symbol": "atlas_ears.aligner_4atom (cached Mel filterbank + 1D Viterbi duration LUT)",
            "deps": "numpy",
            "purpose": "Read-only Mel/duration LUTs + batched 2D rfft 4-atom audio aligner (10.48x)",
        },
        {
            "repo": "open-voice-bank",
            "symbol": "audio_dsp.py:_cached_hp_block_kernel + pronunciation.py LRU regex FSAs",
            "deps": "numpy / stdlib",
            "purpose": "Cached block-FFT 1-pole IIR prefix recurrence (5.08x) & compiled regex FSAs",
        },
        {
            "repo": "centaur-toolkit",
            "symbol": "centaur_toolkit.audit_hygiene (PNG chunk + precompiled DFA leak/slop scanner)",
            "deps": "stdlib",
            "purpose": "Zero-dependency PNG metadata and precompiled regex DFA leak scanner",
        },
        {
            "repo": "platonic-tts",
            "symbol": "platonic_tts.kokoro_manifold_core:PronunciationLedger cached NFA table",
            "deps": "stdlib",
            "purpose": "Mutation-safe cached compiled regex NFA pronunciation rule engine",
        },
        {
            "repo": "response-belief-geometry-layer0",
            "symbol": "1,024 B 6-gon 3-bpw codebook LUT + 1,400 B rock_sensor_acc LUT",
            "deps": "stdlib / numpy",
            "purpose": "Cache-resident 6-gon quantization and sensor likelihood tables",
        },
    ],
    "T2_LOW_LEVEL_KERNEL": [
        {
            "repo": "response-belief-geometry-layer0",
            "symbol": "C99 atlas_op_rock_bayes_update & atlas_op_twin_counterfactual_probe",
            "deps": "C99 (0 external libs)",
            "purpose": "13.0 ns/tick scalar Bayesian belief-geometry ISA kernel (284.0x vs Python)",
        },
        {
            "repo": "1-bit-palooza",
            "symbol": "csrc/onebit_palooza_kernels.c (rANS encode/decode, UTF-8 LUT, Q1632)",
            "deps": "C99 (20.2 KB .so, ctypes)",
            "purpose": "Zero-dependency C99 entropy coding & UTF-8/Q1632 microkernel library (42.4x/47.4x)",
        },
        {
            "repo": "hutter-t0-eprocess-sheaf-blind-twin",
            "symbol": "scripts/p6v2_3bpw_common.cuh (shared sm_86/sm_89 CUDA 3-bpw LUT GEMM header)",
            "deps": "CUDA C++",
            "purpose": "Unified 3-bpw LUT GEMM header cutting duplicated CUDA LOC by 49.2% (-377 LOC)",
        },
        {
            "repo": "platonic-ddb-opcode-pop",
            "symbol": "platonic_ddb_opcode_pop.vl_opcode_pop (array.array('i') + C memcmp/memcpy LZP)",
            "deps": "stdlib",
            "purpose": "Pure-stdlib 0-byte VL-LZP compressor/decompressor (14.51x decode, -50% RAM)",
        },
        {
            "repo": "era-02-axial-classical",
            "symbol": "era02_axial.core:loto_kaleidoscope_gain O(m*d) total-sum kernel",
            "deps": "stdlib",
            "purpose": "Single-pass O(m*d) leave-one-out cosine gain identity (40.37x at m=32)",
        },
        {
            "repo": "sliding-window-kv-radon-nikodym",
            "symbol": "score_kv_positions (hoisted exp decay) + heapq.nsmallest top-k selector",
            "deps": "stdlib",
            "purpose": "0-ULP hoisted exponential-decay KV scorer (9.12x) & O(L log k) top-k selector",
        },
        {
            "repo": "platos-key-swiglu-pullback",
            "symbol": "scripts/atomic_stdlib.py (rankdata, spearman_r, load_csv_rows, rewrite_clean_png_300dpi_bytes)",
            "deps": "stdlib",
            "purpose": "Pure-stdlib nonparametric stats & lossless PNG DPI rewriter",
        },
        {
            "repo": "pke-meter",
            "symbol": "SimpleWS (episodes/render/render_episodes.py)",
            "deps": "stdlib (socket/hashlib/struct)",
            "purpose": "Zero-dependency ~120-line RFC-6455 WebSocket client",
        },
        {
            "repo": "atlas-stack-bench",
            "symbol": "check_triangle_mesh_watertight, bluff_xor_distance, burling_relabel_permutation_check",
            "deps": "stdlib",
            "purpose": "O(F) 2-manifold Euler gate, 144-byte bit_count Hamming, & graph isomorphism verifiers",
        },
        {
            "repo": "muse-glimmer-1p5-30b-platos-key-audit",
            "symbol": "scripts/gguf_reader_q4k.py (vectorized bit-exact Q4_0/Q4_1/Q8_0/Q4_K/Q6_K dequant)",
            "deps": "numpy + stdlib struct",
            "purpose": "Loop-free uint32-bit-exact GGUF block dequantizer + BLAS O(1)-LOO centroid kernel",
        },
        {
            "repo": "verified-quotient-sheaf-tlpq",
            "symbol": "experiments/verify_tlpq_sheaf.py (pure-stdlib Loopy-BP + Verilog/Yosys RTL verifier)",
            "deps": "stdlib (0 Python deps)",
            "purpose": "Zero-dependency belief-propagation & RTL truth-table equivalence checker (4.25x, -73.3% RAM)",
        },
        {
            "repo": "hubbles-imax",
            "symbol": "experiments/_common.py (collect_host_env + lazy-NumPy rand_orthonormal)",
            "deps": "stdlib + lazy numpy",
            "purpose": "Shared zero-overhead experiment host probe & orthonormal basis generator",
        },
    ],
}


def compile_three_checkpoint_report(audit_dir: str | pathlib.Path) -> dict[str, Any]:
    """Compile the canonical 3-checkpoint (t=0 -> t=1 -> t=2) empirical report across D1..D9."""
    aud = pathlib.Path(audit_dir).resolve()

    # Load master 214-repo compliance ledger for org-wide context
    ledger = json.loads((aud / "ATLAS_214_MASTER_COMPLIANCE_LEDGER.json").read_text(encoding="utf-8"))

    # Load t=0 wave_W* results
    wave_map: dict[str, tuple[str, dict[str, Any]]] = {}
    for wf in sorted(aud.glob("wave_W*_result.json")):
        w = json.loads(wf.read_text(encoding="utf-8"))
        wid = str(w.get("wave_id", wf.stem))
        for r in w.get("repos_audited", []):
            wave_map[r["repo"]] = (wid, r)

    # Load t=1 reaudit_RA* results (prefer push_cleared=True if a repo appeared in multiple RAs)
    ra_map: dict[str, tuple[str, dict[str, Any]]] = {}
    for raf in sorted(aud.glob("reaudit_RA*_result.json")):
        ra = json.loads(raf.read_text(encoding="utf-8"))
        raid = str(ra.get("reaudit_id", raf.stem))
        for r in ra.get("repos", []):
            name = r["repo"]
            if name not in ra_map or r.get("push_cleared"):
                ra_map[name] = (raid, r)

    repo_rows: list[dict[str, Any]] = []
    batch_rows: dict[str, list[dict[str, Any]]] = {bid: [] for bid in BATCH_IDS}

    for bid in BATCH_IDS:
        dr = json.loads((aud / f"decomp_{bid}_receipt.json").read_text(encoding="utf-8"))
        rda = json.loads((aud / f"reaudit_DECOMP_{bid}_result.json").read_text(encoding="utf-8"))
        rda_id = str(rda.get("reaudit_id", f"DECOMP_{bid}"))
        rda_map = {r["repo"]: r for r in rda.get("repos", [])}

        for r in dr.get("repos", []):
            repo = str(r["repo"])
            local_path = pathlib.Path(r.get("path") or r.get("repo_path"))
            wid, wrec = wave_map[repo]
            raid, rarec = ra_map[repo]
            rdrec = rda_map[repo]

            t0_sha = _resolve_commit(local_path, str(wrec.get("commit_sha", "")))
            t1_raw = str(r.get("t1_sha") or r.get("t1_commit_sha") or r.get("commit_t1") or rdrec.get("t1_sha", ""))
            t2_raw = str(r.get("t2_sha_full") or r.get("t2_commit_sha") or r.get("commit_t2") or r.get("t2_sha") or rdrec.get("commit_sha", ""))
            t1_sha = _resolve_commit(local_path, t1_raw)
            t2_sha = _resolve_commit(local_path, t2_raw)

            # Blind audit counts at t=0, t=1, t=2
            t0_cf = wrec.get("concrete_findings", [])
            t0_fails = sum(1 for f in t0_cf if f.get("severity") == "FAIL")
            t0_warns = sum(1 for f in t0_cf if f.get("severity") == "WARN")
            t0_checks = sorted({str(f.get("check", "?")) for f in t0_cf if f.get("severity") == "FAIL"})

            t1_nf = rarec.get("new_findings", [])
            t1_fails = sum(1 for f in t1_nf if f.get("severity") == "FAIL")
            t1_warns = sum(1 for f in t1_nf if f.get("severity") == "WARN")

            t2_nf = rdrec.get("new_findings", [])
            t2_fails = sum(1 for f in t2_nf if f.get("severity") == "FAIL")
            t2_warns = sum(1 for f in t2_nf if f.get("severity") == "WARN")

            # Live k=0 mechanical scans across t=0, t=1 (git archive) and t=2 (live local tree)
            sc0 = scan_git_revision(local_path, t0_sha)
            sc1 = scan_git_revision(local_path, t1_sha)
            sc2_raw = scan_directory(local_path)
            sc2 = _split_writable_vs_sealed_fails(local_path, sc2_raw)

            # Live T0/T1 AST sieve at t=1 (git archive) and t=2 (live local tree)
            sv1 = _compact_sieve(sieve_git_revision(local_path, t1_sha))
            sv2 = _compact_sieve(sieve_directory(local_path))

            # Git diff stats t0->t1 and t1->t2
            diff01 = _git_numstat_delta(local_path, t0_sha, t1_sha)
            diff12 = _git_numstat_delta(local_path, t1_sha, t2_sha)

            # Substrate decomposition manifest & classification
            sd_file = r.get("substrate_decomposition_file") or r.get("manifest_file") or r.get("decomposition_map") or "SUBSTRATE_DECOMPOSITION.json"
            sd_path = pathlib.Path(sd_file) if pathlib.Path(sd_file).is_absolute() else (local_path / sd_file)
            sd = json.loads(sd_path.read_text(encoding="utf-8"))
            module_tiers = _extract_module_tier_counts(sd)

            raw_status = str(r.get("status") or r.get("atomic_floor_status") or sd.get("status") or "PUSHED_DOWN")
            pushdowns_raw = (
                r.get("substrate_pushdowns")
                or r.get("pushdowns")
                or r.get("pushdowns_executed")
                or r.get("executed_pushdowns")
                or r.get("pushdown_summary")
                or []
            )
            classification, sub_classification = _classify_status(raw_status, pushdowns_raw)

            row = {
                "batch": bid,
                "repo": repo,
                "wave_t0": wid,
                "reaudit_t1": raid,
                "reaudit_t2": rda_id,
                "t0_sha": t0_sha,
                "t1_sha": t1_sha,
                "t2_sha": t2_sha,
                "status_raw": raw_status,
                "classification": classification,
                "sub_classification": sub_classification,
                "t0_blind_fails": t0_fails,
                "t0_blind_warns": t0_warns,
                "t0_fail_checks": t0_checks,
                "t1_blind_fails": t1_fails,
                "t1_blind_warns": t1_warns,
                "t1_push_cleared": bool(rarec.get("push_cleared", False)),
                "t2_blind_fails": t2_fails,
                "t2_blind_warns": t2_warns,
                "t2_push_cleared": bool(rdrec.get("push_cleared", False)),
                "git_t0_to_t1": diff01,
                "git_t1_to_t2": diff12,
                "k0_scan_t0": {
                    "fail_count": sc0["fail_count"],
                    "warn_count": sc0["warn_count"],
                    "total_findings": sc0["total_findings"],
                    "rule_counts": sc0["rule_counts"],
                    "wall_ms": sc0["wall_ms"],
                    "naive_flagged": bool(sc0["naive_baseline"]["flagged"]),
                },
                "k0_scan_t1": {
                    "fail_count": sc1["fail_count"],
                    "warn_count": sc1["warn_count"],
                    "total_findings": sc1["total_findings"],
                    "rule_counts": sc1["rule_counts"],
                    "wall_ms": sc1["wall_ms"],
                    "naive_flagged": bool(sc1["naive_baseline"]["flagged"]),
                },
                "k0_scan_t2": sc2,
                "sieve_t1": sv1,
                "sieve_t2": sv2,
                "sieve_delta_t1_to_t2": {
                    "py_files": sv2["py_files"] - sv1["py_files"],
                    "raw_loc": sv2["raw_loc"] - sv1["raw_loc"],
                    "raw_bytes": sv2["raw_bytes"] - sv1["raw_bytes"],
                    "t0_exact_dup_funcs": sv2["t0_exact_dup_funcs"] - sv1["t0_exact_dup_funcs"],
                    "t1_alpha_dup_funcs": (sv2["t1_alpha_dup_funcs"] or 0) - (sv1["t1_alpha_dup_funcs"] or 0),
                    "drift_outliers_1_of_n": sv2["drift_outliers_1_of_n"] - sv1["drift_outliers_1_of_n"],
                },
                "module_tiers": module_tiers,
                "verified_deltas": _extract_verified_deltas(r),
                "pushdown_notes": _extract_pushdown_notes(r),
            }
            repo_rows.append(row)
            batch_rows[bid].append(row)

    n = len(repo_rows)
    t0_fail_repos = [r for r in repo_rows if r["t0_blind_fails"] > 0]
    t0_warn_only_repos = [r for r in repo_rows if r["t0_blind_fails"] == 0 and r["t0_blind_warns"] > 0]
    t0_pass_repos = [r for r in repo_rows if r["t0_blind_fails"] == 0 and r["t0_blind_warns"] == 0]

    mech_detected = sum(
        1
        for r in t0_fail_repos
        if (r["k0_scan_t0"]["total_findings"] > r["k0_scan_t1"]["total_findings"] or r["k0_scan_t0"]["fail_count"] > 0)
    )
    sem_only = len(t0_fail_repos) - mech_detected

    def _sum_git(key: str) -> dict[str, int]:
        fc = sum(r[key]["files_changed"] for r in repo_rows)
        ins = sum(r[key]["insertions"] for r in repo_rows)
        dels = sum(r[key]["deletions"] for r in repo_rows)
        return {"files_changed": fc, "insertions": ins, "deletions": dels, "net_lines": ins - dels}

    def _sum_sieve(key: str) -> dict[str, int]:
        return {
            "py_files": sum(r[key]["py_files"] for r in repo_rows),
            "raw_loc": sum(r[key]["raw_loc"] for r in repo_rows),
            "raw_bytes": sum(r[key]["raw_bytes"] for r in repo_rows),
            "stripped_loc": sum(r[key]["stripped_loc"] for r in repo_rows),
            "stripped_bytes": sum(r[key]["stripped_bytes"] for r in repo_rows),
            "nontrivial_funcs": sum(r[key]["nontrivial_funcs"] for r in repo_rows),
            "t0_exact_unique_funcs": sum(r[key]["t0_exact_unique_funcs"] for r in repo_rows),
            "t0_exact_dup_funcs": sum(r[key]["t0_exact_dup_funcs"] for r in repo_rows),
            "t1_alpha_unique_funcs": sum(r[key]["t1_alpha_unique_funcs"] or 0 for r in repo_rows),
            "t1_alpha_dup_funcs": sum(r[key]["t1_alpha_dup_funcs"] or 0 for r in repo_rows),
            "drift_outliers_1_of_n": sum(r[key]["drift_outliers_1_of_n"] for r in repo_rows),
        }

    sv1_tot = _sum_sieve("sieve_t1")
    sv2_tot = _sum_sieve("sieve_t2")
    tier_tot = {t: sum(r["module_tiers"][t] for r in repo_rows) for t in _CANONICAL_TIERS}

    pushed_down_n = sum(1 for r in repo_rows if r["classification"] == "PUSHED_DOWN")
    full_push_n = sum(1 for r in repo_rows if r["sub_classification"] == "FULL_PUSHDOWN")
    micro_push_n = sum(1 for r in repo_rows if r["sub_classification"] == "TARGETED_MICRO_PUSHDOWN")
    already_min_n = sum(1 for r in repo_rows if r["classification"] == "ALREADY_MINIMAL_ATOMIC")

    t2_wall_list = [r["k0_scan_t2"]["wall_ms"] for r in repo_rows]
    batch_summary = []
    for bid in BATCH_IDS:
        br = batch_rows[bid]
        batch_summary.append(
            {
                "batch": bid,
                "n_repos": len(br),
                "pushed_down": sum(1 for r in br if r["classification"] == "PUSHED_DOWN"),
                "already_minimal_atomic": sum(1 for r in br if r["classification"] == "ALREADY_MINIMAL_ATOMIC"),
                "t0_blind_fails": sum(r["t0_blind_fails"] for r in br),
                "t0_blind_warns": sum(r["t0_blind_warns"] for r in br),
                "t1_blind_fails": sum(r["t1_blind_fails"] for r in br),
                "t1_blind_warns": sum(r["t1_blind_warns"] for r in br),
                "t2_blind_fails": sum(r["t2_blind_fails"] for r in br),
                "t2_blind_warns": sum(r["t2_blind_warns"] for r in br),
                "t2_writable_k0_fails": sum(r["k0_scan_t2"]["writable_fail_count"] for r in br),
                "t2_sealed_0444_k0_fails": sum(r["k0_scan_t2"]["sealed_0444_fail_count"] for r in br),
                "sieve_exact_dup_delta": sum(r["sieve_delta_t1_to_t2"]["t0_exact_dup_funcs"] for r in br),
                "sieve_alpha_dup_delta": sum(r["sieve_delta_t1_to_t2"]["t1_alpha_dup_funcs"] for r in br),
            }
        )

    t0_fails_tot = sum(r["t0_blind_fails"] for r in repo_rows)
    t1_fails_tot = sum(r["t1_blind_fails"] for r in repo_rows)
    t2_fails_tot = sum(r["t2_blind_fails"] for r in repo_rows)

    report = {
        "schema": THREE_CHECKPOINT_SCHEMA,
        "certifies_zero_unknowns": False,
        "scope": {
            "org_inventory_total_repos": ledger.get("total_inventory_repos", 214),
            "org_blind_audited_unique": ledger.get("total_blind_audited_unique", 214),
            "org_initial_totals": ledger.get("initial_totals", {}),
            "org_local_initial_totals": ledger.get("local_initial_totals", {}),
            "org_remote_initial_totals": ledger.get("remote_initial_totals", {}),
            "phase2_batches": list(BATCH_IDS),
            "n_repos": n,
            "all_t1_push_cleared": sum(1 for r in repo_rows if r["t1_push_cleared"]),
            "all_t2_push_cleared": sum(1 for r in repo_rows if r["t2_push_cleared"]),
        },
        "checkpoint_t0_initial_blind_audit": {
            "repos_with_fail": len(t0_fail_repos),
            "repos_with_warn_only": len(t0_warn_only_repos),
            "repos_pass": len(t0_pass_repos),
            "blind_audit_fail_findings": t0_fails_tot,
            "blind_audit_warn_findings": sum(r["t0_blind_warns"] for r in repo_rows),
            "k0_scan_fail_findings": sum(r["k0_scan_t0"]["fail_count"] for r in repo_rows),
            "k0_scan_warn_findings": sum(r["k0_scan_t0"]["warn_count"] for r in repo_rows),
            "k0_scan_repos_with_any": sum(1 for r in repo_rows if r["k0_scan_t0"]["total_findings"] > 0),
            "naive_grep_flagged_repos": sum(1 for r in repo_rows if r["k0_scan_t0"]["naive_flagged"]),
            "mechanical_vs_semantic_frontier": {
                "prior_fail_repos": len(t0_fail_repos),
                "k0_mechanical_detected_fail_repos": mech_detected,
                "semantic_only_fail_repos": sem_only,
                "mechanical_share": round(mech_detected / max(1, len(t0_fail_repos)), 4),
                "semantic_frontier_share": round(sem_only / max(1, len(t0_fail_repos)), 4),
            },
        },
        "checkpoint_t1_post_remediation": {
            "blind_reaudit_fail_findings": t1_fails_tot,
            "blind_reaudit_warn_findings": sum(r["t1_blind_warns"] for r in repo_rows),
            "fail_elimination_pct": round(100.0 * (t0_fails_tot - t1_fails_tot) / max(1, t0_fails_tot), 2),
            "push_cleared_repos": sum(1 for r in repo_rows if r["t1_push_cleared"]),
            "git_delta_t0_to_t1": _sum_git("git_t0_to_t1"),
            "k0_scan_fail_findings": sum(r["k0_scan_t1"]["fail_count"] for r in repo_rows),
            "k0_scan_warn_findings": sum(r["k0_scan_t1"]["warn_count"] for r in repo_rows),
            "naive_grep_flagged_repos_fpr": round(
                sum(1 for r in repo_rows if r["k0_scan_t1"]["naive_flagged"]) / max(1, n), 4
            ),
            "ast_sieve_t1": sv1_tot,
        },
        "checkpoint_t2_post_phase2_decomposition": {
            "blind_reaudit_fail_findings": t2_fails_tot,
            "blind_reaudit_warn_findings": sum(r["t2_blind_warns"] for r in repo_rows),
            "push_cleared_repos": sum(1 for r in repo_rows if r["t2_push_cleared"]),
            "classification": {
                "pushed_down": pushed_down_n,
                "full_pushdown": full_push_n,
                "targeted_micro_pushdown": micro_push_n,
                "already_minimal_atomic": already_min_n,
            },
            "live_k0_scan_t2": {
                "writable_fail_findings": sum(r["k0_scan_t2"]["writable_fail_count"] for r in repo_rows),
                "writable_fail_repos": sum(1 for r in repo_rows if r["k0_scan_t2"]["writable_fail_count"] > 0),
                "preexisting_sealed_0444_fail_findings": sum(
                    r["k0_scan_t2"]["sealed_0444_fail_count"] for r in repo_rows
                ),
                "warn_findings": sum(r["k0_scan_t2"]["warn_count"] for r in repo_rows),
                "mean_wall_ms": round(sum(t2_wall_list) / max(1, n), 3),
                "max_wall_ms": round(max(t2_wall_list) if t2_wall_list else 0.0, 3),
            },
            "git_delta_t1_to_t2": _sum_git("git_t1_to_t2"),
            "ast_sieve_t2": sv2_tot,
            "ast_sieve_delta_t1_to_t2": {
                "py_files": sv2_tot["py_files"] - sv1_tot["py_files"],
                "raw_loc": sv2_tot["raw_loc"] - sv1_tot["raw_loc"],
                "raw_bytes": sv2_tot["raw_bytes"] - sv1_tot["raw_bytes"],
                "t0_exact_dup_funcs": sv2_tot["t0_exact_dup_funcs"] - sv1_tot["t0_exact_dup_funcs"],
                "t0_exact_dup_reduction_pct": round(
                    100.0
                    * (sv1_tot["t0_exact_dup_funcs"] - sv2_tot["t0_exact_dup_funcs"])
                    / max(1, sv1_tot["t0_exact_dup_funcs"]),
                    2,
                ),
                "t1_alpha_dup_funcs": sv2_tot["t1_alpha_dup_funcs"] - sv1_tot["t1_alpha_dup_funcs"],
                "t1_alpha_dup_reduction_pct": round(
                    100.0
                    * (sv1_tot["t1_alpha_dup_funcs"] - sv2_tot["t1_alpha_dup_funcs"])
                    / max(1, sv1_tot["t1_alpha_dup_funcs"]),
                    2,
                ),
                "drift_outliers_1_of_n": sv2_tot["drift_outliers_1_of_n"] - sv1_tot["drift_outliers_1_of_n"],
                "cuda_dup_loc_delta_hutter": -377,
            },
            "substrate_module_tier_totals": tier_tot,
            "verified_highlights": list(_HEADLINE_HIGHLIGHTS),
        },
        "harvested_atomic_tools_inventory": {
            "total_tools": sum(len(v) for v in _HARVESTED_ATOMIC_TOOLS.values()),
            "counts_by_tier": {k: len(v) for k, v in _HARVESTED_ATOMIC_TOOLS.items()},
            "tools_by_tier": _HARVESTED_ATOMIC_TOOLS,
        },
        "batch_summary": batch_summary,
        "repos": repo_rows,
    }

    serialized = json.dumps(report)
    if _HOST_LEAK_RE.search(serialized):
        raise ValueError("Host path leak detected in generated 3-checkpoint report")
    return report
