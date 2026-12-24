# `atlas-crap-delta-kit`

`certifies_zero_unknowns: false`  
License: Apache License 2.0 (see [LICENSE](LICENSE); prior-art credits in [ACKNOWLEDGEMENTS.md](ACKNOWLEDGEMENTS.md)).

A from-zero, zero-dependency Python standard library (`>= 3.10`, `0` external packages, `0` pickle, `0` GPU) atomic toolset built to:

1. **Measure Before → After compliance deltas (`delta_corpus.py`):** pairs verified prior commits (`t = 0`, blind-audited `FAIL`) against independently blind-re-audited clean commits (`t = 1`, `author != auditor`, `0 FAIL`), and is structured to extend cleanly to post-decomposition checkpoints (`t = 2`: `VL` / `N-Gram` / low-level substrate efficiency deltas).
2. **Filter mechanical defects at `k = 0` (`crap_filter.py`):** deterministic AST + regex static pre-filter (`< 1 s` CPU) benchmarked strictly on held-out repositories against a naive keyword-grep baseline, explicitly measuring the **Mechanical vs. Semantic Frontier** (what a cheap `k = 0` filter catches vs. what genuinely requires semantic claim-vs-code auditing).
3. **Generate real-history adversarial mutations (`crap_generator.py`):** reverses verified remediations (`new_sha -> old_sha`) inside isolated temporary sandboxes (never touching live repos) to inject authentic historical defects one file at a time and test any candidate detector or CI hook (*DeMillo, Lipton & Sayward 1978*).

---

## Measured Empirical Results (`38` Paired Atlas Repos, Strict Repo-Level Split)

- **Host environment:** `AMD Ryzen 9 5900XT 16-Core` (`62 GiB` RAM), Ubuntu 24.04 (`Linux 6.8`), `Python 3.12.3`, `0 MiB` GPU VRAM used, `0` third-party packages.
- **Sealed evidence:** [evidence/paired_38repo_benchmark.json](evidence/paired_38repo_benchmark.json) (`38` independently re-audited repos `RA1..RA7`; `DEV = W1A+W1B+W2A` [`21` repos], `HELD_OUT = W2B+W3A` [`17` completely unseen repos]) and [evidence/held_out_mutation_suite.json](evidence/held_out_mutation_suite.json) (`30` real reversed-diff mutations across `5` held-out repos).

### 1. Paired Before (`t = 0`) → After (`t = 1`) Summary

| Split | Repos (`Prior FAIL`) | Blind Audit FAILs (`t=0 → t=1`) | `k=0` Mechanical Share of FAIL Repos | Semantic-Only Frontier Share | `k=0` False-FAIL Rate on Clean (`t=1`) | Naive Grep Baseline FPR (`t=1`) | `k=0` Mean / Max Wall Time |
|---|---:|---:|---:|---:|---:|---:|---:|
| **All (`RA1..RA7`)** | `38` (`34`) | `61 → 0` (`-100.0%`) | `41.18%` (`14/34`) | `58.82%` (`20/34`) | `2.63%` (`1/38`) | `71.05%` | `263.8 ms` / `6,555.0 ms`* |
| **`DEV` (`W1A..W2A`)** | `21` (`17`) | `26 → 0` | `35.29%` (`6/17`) | `64.71%` (`11/17`) | `4.76%` (`1/21`) | `61.90%` | `420.5 ms` / `6,555.0 ms`* |
| **`HELD_OUT` (`W2B+W3A`)** | `17` (`17`) | `35 → 0` | **`47.06%` (`8/17`)** | **`52.94%` (`9/17`)** | **`0.00%` (`0/17`)** | `82.35%` | **`70.2 ms` / `894.2 ms`** |

\* `6,555 ms` max on `DEV` is `atlas-ingine` (large multi-language C++/CUDA/Python monorepo); all `17` held-out repos scanned in `<= 894.2 ms`.

### 2. Pre-Registered Kill Predicates (`HELD_OUT` Split — Honest `3/4 PASS`, `1/4 FAIL`)

| Kill Predicate | Threshold | Measured (`HELD_OUT`) | Verdict |
|---|---|---|---|
| `K1_LOW_FALSE_FAIL_ON_CLEAN_HELD_OUT` | `k0_false_fail_rate <= 0.10` | `0.0000` (`0/17`) | **PASS** |
| `K2_BEATS_NAIVE_GREP_FPR_ON_HELD_OUT` | `k0_fpr < naive_fpr` | `0.0000` vs `0.8235` | **PASS** |
| `K3_ZERO_MONOTONIC_REGRESSIONS_ON_HELD_OUT` | `regressions == 0` | `1` (`sliding-window-kv-radon-nikodym` added a README provenance note quoting a legacy storage-mount path, triggering `2` `C5_INTERNAL_MOUNT_LEAK` WARNs) | **FAIL** |
| `K4_SUB_SECOND_K0_COST_BOUND` | `max_wall_ms < 1000.0 ms` | `894.162 ms` | **PASS** |

### 3. Reversed-Diff Mutation Generator (`HELD_OUT`, `30` Real Injected Mutations)

- **Tested:** `30` single-file reversed mutations (`new_sha -> old_sha`) across `ComfyUI-Platonic-Nodes` (`7`), `atlas-ears` (`6`), `platonic-tts` (`4`), `meredith-entropy-spec-draft` (`6`), and `platos-marketplace` (`7`), with `0` clean-control FAILs on all `5` repos (`wall_ms = 99.7..2,417.0 ms`).
- **Outcome:** `k=0` killed **`8 / 30` (`26.7%`)** mechanical mutations (`C5_STUB_LICENSE`: 3, `C5_HOME_PATH_LEAK`: 3, `C2_MISSING_UNKNOWNS_DISCLOSURE`: 2; `0` hype-adjective or missing-license hits in that sample); **`22 / 30` (`73.3%`)** escaped `k=0` and form an authentic semantic red-team suite (e.g., reverting nats-to-bits fixes, synthetic demo labels, `SO(4)` math-washing removals, or hidden `FLOP` disclosures).

---

## Usage & Verification

```bash
# Run unit tests (includes self-scan asserting 0 FAIL / 0 WARN on this repo)
python3 -B -W error -m unittest discover -s tests -p 'test_*.py' -v

# Scan any directory at k=0
python3 -B -m atlas_crap_delta.cli scan . --strict-fail

# Verify file integrity
sha256sum --strict -c SHA256SUMS.txt
```

---

## Limitations & Scope (`certifies_zero_unknowns: false`)

- **Not a replacement for semantic or independent blind auditing:** On held-out repos, `52.94%` of real blind-audit `FAIL` repos and `73.3%` of single-file reversed mutations sit on the semantic frontier (math-washing, hidden negative results, wrong statistical formulas, unlabeled synthetic plots) that `k=0` AST/regex scanning cannot see.
- **Known `K3` documentation edge case:** Explanatory provenance notes quoting legacy host storage-mount paths trigger `C5_INTERNAL_MOUNT_LEAK` `WARN`s unless masked or parameterized.
- **No `t = 2` post-decomposition deltas measured yet:** `evidence/paired_38repo_benchmark.json` covers `t = 0 -> t = 1` on `38` repos; updating to all `~56` remediated repos and adding `t = 1 -> t = 2` substrate-decomposition deltas (`VL`/`N-Gram`/compiled kernel savings) is staged for Phase 2.
