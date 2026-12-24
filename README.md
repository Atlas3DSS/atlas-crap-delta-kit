# `atlas-crap-delta-kit` (`v0.2.0`)

`certifies_zero_unknowns: false`  
License: Apache License 2.0 (see [LICENSE](LICENSE); prior-art credits in [ACKNOWLEDGEMENTS.md](ACKNOWLEDGEMENTS.md)).

A from-zero, zero-dependency Python standard library (`>= 3.10`, `0` external packages, `0` pickle, `0` GPU) atomic toolset built to:

1. **Measure Before -> After compliance deltas (`delta_corpus.py`):** pairs verified prior commits (`t = 0`, blind-audited `FAIL`) against independently blind-re-audited clean commits (`t = 1`, `author != auditor`, `0 FAIL`) on a strict repo-level `DEV` vs. `HELD_OUT` split.
2. **Compile 3-checkpoint org-wide empirical deltas (`three_checkpoint.py`):** joins `t = 0` (initial blind audit), `t = 1` (post-remediation blind re-audit), and `t = 2` (post-Phase-2 atomic substrate decomposition blind re-audit) across all `46` decomposed Atlas repositories (`D1..D9`), running live `k = 0` scanning and `T0/T1` AST sieving at each checkpoint without mutating live worktrees.
3. **Strip & deduplicate code pre-LLM (`ast_sieve.py`):** strips comments and docstrings via Python `ast`, clusters functions by exact normalized-body SHA-256 (`T0`) and alpha-normalized structural SHA-256 (`T1`), and flags 1-of-N copy-drift outliers.
4. **Filter mechanical defects at `k = 0` (`crap_filter.py`):** deterministic AST + regex static pre-filter (`< 1 s` CPU) benchmarked strictly on held-out repositories against a naive keyword-grep baseline, explicitly measuring the **Mechanical vs. Semantic Frontier**.
5. **Generate real-history adversarial mutations (`crap_generator.py`):** reverses verified remediations (`new_sha -> old_sha`) inside isolated temporary sandboxes (never touching live repos) to inject authentic historical defects one file at a time (*DeMillo, Lipton & Sayward 1978*).

---

## 3-Checkpoint `(t = 0 -> t = 1 -> t = 2)` Org-Wide Empirical Delta Report (`46` Repos, `D1..D9`)

- **Org context (`ATLAS_214_MASTER_COMPLIANCE_LEDGER`):** `214/214` (`100.0%`) unique Atlas repositories blind-audited at `t = 0` (`132 FAIL`, `61 WARN`, `21 PASS`; `110` local: `55 FAIL / 38 WARN / 17 PASS`; `104` remote: `77 FAIL / 23 WARN / 4 PASS`).
- **Phase-2 scope:** All `46` remediated and Phase-2 decomposed repositories across batches `D1..D9` (`46/46` independently blind-re-audited `push_cleared = true` at both `t = 1` and `t = 2`).
- **Sealed evidence:** [evidence/three_checkpoint_46repo_delta.json](evidence/three_checkpoint_46repo_delta.json) (repo names and commit SHAs only; `0` host-path leaks).

### 1. Checkpoint Trajectory (`t = 0 -> t = 1 -> t = 2`, `46` Repos)

| Metric | `t = 0` (Initial Blind Audit) | `t = 1` (Post-Remediation) | `t = 2` (Post-Phase-2 Decomposition) | Net Delta (`t = 0 -> t = 2` or `t = 1 -> t = 2`) |
|---|---:|---:|---:|---:|
| Blind-audit `FAIL` findings | `79` (`43/46` repos) | `0` (`-100.0%`) | `0` (`46/46` push-cleared) | `-79` (`-100.0%`) |
| Blind-audit `WARN` findings | `91` (`3` warn-only repos) | `5` | `11` (non-blocking notes) | `-80` (`-87.9%`) |
| Live `k = 0` writable `FAIL`s | `10` (+ `4` pre-existing `0444`*) | `0` (+ `4` `0444`*) | **`0`** (+ `4` `0444`*) | `-10` writable (`0/46` repos) |
| Live `k = 0` `WARN` findings | `42` | `5` | **`1`** (sealed evidence) | `-41` (`-97.6%`) |
| Live `k = 0` scan wall time (mean / max) | — | — | `37.99 ms` / `345.27 ms` | sub-second across all `46` |
| Git diff (`files` / `+ins` / `-del`) | baseline | `290` / `+6,794` / `-1,085` | `187` / `+14,192` / `-4,401` | `t0->t1` then `t1->t2` |
| `ast_sieve` `T0` exact dup funcs | — | `45` | **`1`** | **`-44` (`-97.78%`)** |
| `ast_sieve` `T1` alpha dup funcs | — | `48` | **`3`** | **`-45` (`-93.75%`)** |
| `ast_sieve` 1-of-N drift outliers | — | `2` | **`0`** | **`-2` (`-100.0%`)** |
| `ast_sieve` Python `raw_loc` / `raw_bytes` | — | `76,439` / `3,210,070` | `75,706` / `3,166,922` | `-733 LOC` / `-43,148 B` (+ `-377` CUDA LOC) |

\* All `4` non-writable `k = 0` `FAIL`s are pre-existing immutable (`0444`) sealed-evidence rows (`"exact_two_sided_p": 0.0`) inside `atlas-microfiche-fleas/evidence/pvft_4family_burling_multiseed_power_08_results.json`, recorded as `FAIL_PREEXISTING_SEALED_0444` in `reaudit_DECOMP_D6`. Across all `46` repos at `t = 0`, `k = 0` detected `39.53%` (`17/43`) of prior `FAIL` repos while `60.47%` (`26/43`) sat on the semantic frontier; naive keyword grep false-alarmed on `67.39%` (`31/46`) of clean `t = 1` repos.

### 2. Phase-2 Classification & Substrate Module Tier Distribution (`46` Repos)

- **Classification (`46` repos):** **`37` `PUSHED_DOWN`** (`34` full substrate pushdowns + `3` targeted micro-pushdowns on near-atomic `D3` repos: `platonic-ants`, `platonic-tts`, `ComfyUI-Platonic-Nodes`) and **`9` `ALREADY_MINIMAL_ATOMIC`** (manifest-only, `0` code changes: `platos-marketplace`, `quotient-manifold-bridges`, `gutenbergs-slide-deck`, `monkey-musings`, `enclosure-bullshit-tunnel`, `ancient-script-and-voice-manifold-open-log`, `era-01-cuneiform-bronze`, `era-03-manuscript-codex`, `era-04-gutenberg-print-horizon`).
- **Classified module totals across `46` `SUBSTRATE_DECOMPOSITION.json` manifests (`291` modules):**
  - `T0_VL_EXACT`: `86` (`29.6%`)
  - `T1_NGRAM_LUT`: `25` (`8.6%`)
  - `T2_LOW_LEVEL_KERNEL`: `174` (`59.8%`)
  - `T3_MINIMAL_NEURAL_RESIDUAL`: `6` (`2.1%`)

### 3. Verified Headline `t = 1 -> t = 2` Substrate Pushdown Gains

| Repo (`Batch`) | Pushdown Mechanism | Measured `t = 1 -> t = 2` Gain | Parity Verification |
|---|---|---|---|
| `dickes-switch` (`D4`) | `O(n!*n)` permutations -> 9-bit bitmask DAG automaton | **`2,265.5x`** (`289.854 ms -> 0.128 ms`, `n=9`) | Bit-exact `PWOPruneReport` (`6/6` cases) |
| `response-belief-geometry-layer0` (`D9`) | Python loop -> C99 ISA (`13.0 ns/tick`) + T1 6-gon/sensor LUTs | **`284.0x`** C99 (`369.24 ms -> 1.30 ms` / 100k; `2.0x` Py) | Exact `BG-T1..BG-T4`; Toggle-OFF `0.0` |
| `platonic-ants` (`D3`) | `T3 -> T0` Toggle-OFF=`0.0` zero-FLOP short-circuit | **`112.6x`** (`0.5743 ms -> 0.0051 ms`) | `max_abs_diff = 0.0` |
| `1-bit-palooza` (`D7`) | 4x256 UTF-8 LUT + zero-dep C99 rANS/UTF-8/Q1632 `.so` | **`47.4x`** UTF-8 / **`42.4x`** rANS enc / `31.5x` dec | 0-bit exact blob & SHA-256 across 4 seams |
| `era-02-axial-classical` (`D9`) | `O(m^2*d)` LOTO -> `O(m*d)` total-sum identity | **`40.37x`** (`181.127 ms -> 4.487 ms`, `m=32`) | Exact 6-decimal parity + zero-vector case |
| `frm-experiment-viewer` (`D5`) | Dynamic `eval()` -> T1 static `_CUT_PREDICATES` dispatch LUT | **`18.74x`** (`668.40 -> 35.66 us`); `eval()` WARN `2 -> 0` | Bit-exact JSON SHA-256 parity |
| `muse-glimmer-1p5-30b-platos-key-audit` (`D8`) | BLAS `O(1)`-LOO centroid + vectorized GGUF dequant | **`17.48x`** LOOCV (`10.66 -> 0.61 ms`); `3.42x` Q4_1 RAM | Exact LOOCV; uint32 bit-exact dequant |
| `platonic-ddb-opcode-pop` (`D3`) | Boxed list -> `array.array('i')` + C slice memcmp/memcpy | **`14.51x`** dec (`3.57 -> 0.246 ms`); `-50.0%` hash RAM | Bit-exact 175 B bitstream |
| `platonic-te-vae` (`D6`) | 5D broadcast -> T1 64x2 Weyl A2 LUT + chunked BLAS | **`14.25x`** (`231.87 -> 16.27 ms`); **`3.80x`** RAM | 100% exact codebook, `rel_mse_diff = 0.0` |
| `atlas-ears` (`D3`) | Cached Mel + duration LUTs + batched 2D `rfft`/GEMM | **`10.48x`** (`34.78 -> 3.32 ms`, RTF `0.00166`) | Exact identical integer boundary splits |
| `sliding-window-kv-radon-nikodym` (`D7`) | Hoisted `exp(-1/tau)` + `heapq.nsmallest` + clean prose | **`9.12x`** (`101.14 -> 11.09 ms`); scan WARN `2 -> 0` | 0-ULP bitwise across 12 regimes |
| `meredith-entropy-spec-draft` (`D7`) | Unbounded `O(T)` history -> `O(max_order)` ring window | **`9.07x`** RAM (`-88.98%`, `883 -> 97 KB`); `1.97x` speed | Bit-exact `propose()` parity |
| `ComfyUI-Platonic-Nodes` (`D3`) | `read_bytes()` -> `O(1)` 1 MiB streaming SHA-256 | **`8.0x`** RAM (`16.78 -> 2.10 MB` on 16 MiB file) | Bit-exact SHA-256 |
| `open-voice-bank` (`D6`) | Per-sample IIR loop -> T1 block-FFT recurrence + LRU FSAs | **`5.08x`** (`98.10 -> 19.33 ms`, 30s); `2.04x` pron | `max_abs_diff = 0.0`, exact QA |
| `verified-quotient-sheaf-tlpq` (`D4`) | Removed `numpy` + optional `matplotlib` (`2 -> 0` deps) | **`4.25x`** (`3.046 -> 0.717 s`); **`-73.3%`** RSS | `6/6` gates exact; Icarus==Python 512/512 |
| `noise-cube-polarizing-visors` (`D2`) | Removed `scipy` (~120 MB) -> T0 256 B SOS/zi + pure NumPy | **`2.75x`** (`3.668 -> 1.334 s`); **`-67.8%`** RSS | `max_diff <= 8.56e-16`; `6/6` gates exact |
| `dicke-folded-ipi-denoiser` (`D2`) | Shared single `rfft` + phasor table across 8 scan bands | **`-74.5%`** RSS (`356.7 -> 90.84 MiB`); `-27.2%` latency | 0-ULP bit-exact across 12 WAVs |
| `centaur-toolkit` (`D1`) | Lazy submodule imports + precompiled DFA + hash dedup | **`-59.4%`** cold import (`39.80 -> 16.18 ms`); `1.67x` DFA | Exact parity; exact dups `1 -> 0` |
| `response-platos-key-ecosystem` (`D8`) | 5 copied scripts -> shared `scripts/verify_common.py` | **`-57.4%`** LOC; **`35 -> 0`** dups; `2 -> 0` drift; `1.94x` | Exact pass on hub + 4 unit CLIs |

### 4. Reusable Low-Level Atomic Tools Harvested (`33` Primitives across `T0 / T1 / T2`)

Full structured inventory is recorded in `harvested_atomic_tools_inventory` inside [evidence/three_checkpoint_46repo_delta.json](evidence/three_checkpoint_46repo_delta.json):

- **`T0_VL_EXACT` (`10` tools):** `centaur_toolkit.seal_prereg` (canonical JSON + SHA-256 sealing), `VerifiedLedger` (SQLite CAS hash-chained commit-or-keep ledger), `ExactRationalLedger` (`fractions.Fraction` CAS), `verify_append_only.py` (append-only JSONL verifier), `rgb_to_ycocg_r` / `cdf53_2d_fwd_int` (0-ULP integer lifting), streaming `verify_sha256` (`O(1)` RAM), `fuzz_horizon_depth` & `entropy_gate_decision`, `Toggle-OFF=0.0` zero-FLOP bypass pattern, 256-byte static Butterworth SOS/zi tables, and unified `verify_common.py`.
- **`T1_NGRAM_LUT` (`11` tools):** 9-bit bitmask DAG topological pruner (`dickes-switch`), 1 KiB `4x256` UTF-8 DFA LUT (`1-bit-palooza`), `_CUT_PREDICATES` static dispatch table (`frm-experiment-viewer`), 43.2 KiB OKLCH gamut `C_max` LUT (`pke-meter`), frozen `64x2` Weyl A2 lattice codebook (`platonic-te-vae`), bounded `O(max_order)` Markov tuple ring (`meredith-entropy-spec-draft`), cached Mel + Viterbi duration LUTs (`atlas-ears`), cached block-FFT IIR kernel + LRU regex FSAs (`open-voice-bank`), PNG metadata + DFA leak scanner (`centaur-toolkit`), mutation-safe cached NFA pronunciation table (`platonic-tts`), and 6-gon/sensor likelihood LUTs (`response-belief-geometry-layer0`).
- **`T2_LOW_LEVEL_KERNEL` (`12` tools):** C99 belief-geometry ISA (`13.0 ns/tick`, `response-belief-geometry-layer0`), C99 rANS/UTF-8/Q1632 microkernel `.so` (`1-bit-palooza`), shared CUDA `p6v2_3bpw_common.cuh` header (`hutter-t0-eprocess-sheaf-blind-twin`), pure-stdlib `array.array('i')` VL-LZP codec (`platonic-ddb-opcode-pop`), `O(m*d)` LOTO cosine gain kernel (`era-02-axial-classical`), hoisted decay KV scorer + `heapq.nsmallest` (`sliding-window-kv-radon-nikodym`), `scripts/atomic_stdlib.py` (`rankdata`/`spearman_r`/PNG DPI rewriter), `SimpleWS` 120-line stdlib RFC-6455 client (`pke-meter`), `check_triangle_mesh_watertight` / `bluff_xor_distance` / graph isomorphism verifiers (`atlas-stack-bench`), vectorized uint32-bit-exact GGUF dequantizer (`muse-glimmer-1p5-30b-platos-key-audit`), pure-stdlib Loopy-BP + RTL verifier (`verified-quotient-sheaf-tlpq`), and `experiments/_common.py` (`hubbles-imax`).

---

## Paired `t = 0 -> t = 1` Held-Out Benchmark (`38` Repos, `v0.1.0` Baseline)

- **Host environment:** `AMD Ryzen 9 5900XT 16-Core` (`62 GiB` RAM), Ubuntu 24.04 (`Linux 6.8`), `Python 3.12.3`, `0 MiB` GPU VRAM used, `0` third-party packages.
- **Sealed evidence:** [evidence/paired_38repo_benchmark.json](evidence/paired_38repo_benchmark.json) (`38` independently re-audited repos `RA1..RA7`; `DEV = W1A+W1B+W2A` [`21` repos], `HELD_OUT = W2B+W3A` [`17` completely unseen repos]) and [evidence/held_out_mutation_suite.json](evidence/held_out_mutation_suite.json) (`30` real reversed-diff mutations across `5` held-out repos).

### 1. Paired Before (`t = 0`) -> After (`t = 1`) Summary

| Split | Repos (`Prior FAIL`) | Blind Audit FAILs (`t=0 -> t=1`) | `k=0` Mechanical Share of FAIL Repos | Semantic-Only Frontier Share | `k=0` False-FAIL Rate on Clean (`t=1`) | Naive Grep Baseline FPR (`t=1`) | `k=0` Mean / Max Wall Time |
|---|---:|---:|---:|---:|---:|---:|---:|
| **All (`RA1..RA7`)** | `38` (`34`) | `61 -> 0` (`-100.0%`) | `41.18%` (`14/34`) | `58.82%` (`20/34`) | `2.63%` (`1/38`) | `71.05%` | `263.8 ms` / `6,555.0 ms`* |
| **`DEV` (`W1A..W2A`)** | `21` (`17`) | `26 -> 0` | `35.29%` (`6/17`) | `64.71%` (`11/17`) | `4.76%` (`1/21`) | `61.90%` | `420.5 ms` / `6,555.0 ms`* |
| **`HELD_OUT` (`W2B+W3A`)** | `17` (`17`) | `35 -> 0` | **`47.06%` (`8/17`)** | **`52.94%` (`9/17`)** | **`0.00%` (`0/17`)** | `82.35%` | **`70.2 ms` / `894.2 ms`** |

\* `6,555 ms` max on `DEV` is `atlas-ingine` (large multi-language C++/CUDA/Python monorepo); all `17` held-out repos scanned in `<= 894.2 ms`.

### 2. Pre-Registered Kill Predicates (`HELD_OUT` Split — Honest `3/4 PASS`, `1/4 FAIL`)

| Kill Predicate | Threshold | Measured (`HELD_OUT`) | Verdict |
|---|---|---|---|
| `K1_LOW_FALSE_FAIL_ON_CLEAN_HELD_OUT` | `k0_false_fail_rate <= 0.10` | `0.0000` (`0/17`) | **PASS** |
| `K2_BEATS_NAIVE_GREP_FPR_ON_HELD_OUT` | `k0_fpr < naive_fpr` | `0.0000` vs `0.8235` | **PASS** |
| `K3_ZERO_MONOTONIC_REGRESSIONS_ON_HELD_OUT` | `regressions == 0` | `1` (`sliding-window-kv-radon-nikodym` quoted a legacy mount path at `t=1`; cleared `2 -> 0` at `t=2`) | **FAIL** (at `t=1`) |
| `K4_SUB_SECOND_K0_COST_BOUND` | `max_wall_ms < 1000.0 ms` | `894.162 ms` | **PASS** |

### 3. Reversed-Diff Mutation Generator (`HELD_OUT`, `30` Real Injected Mutations)

- **Tested:** `30` single-file reversed mutations (`new_sha -> old_sha`) across `ComfyUI-Platonic-Nodes` (`7`), `atlas-ears` (`6`), `platonic-tts` (`4`), `meredith-entropy-spec-draft` (`6`), and `platos-marketplace` (`7`), with `0` clean-control FAILs on all `5` repos (`wall_ms = 99.7..2,417.0 ms`).
- **Outcome:** `k=0` killed **`8 / 30` (`26.7%`)** mechanical mutations (`C5_STUB_LICENSE`: 3, `C5_HOME_PATH_LEAK`: 3, `C2_MISSING_UNKNOWNS_DISCLOSURE`: 2); **`22 / 30` (`73.3%`)** escaped `k=0` and form an authentic semantic red-team suite.

---

## Usage & Verification

```bash
# Run unit tests (self-scan 0 FAIL / 0 WARN, AST sieve, and 3-checkpoint schema/arithmetic checks)
python3 -B -W error -m unittest discover -s tests -p 'test_*.py' -v

# Scan any directory at k=0
python3 -B -m atlas_crap_delta.cli scan . --strict-fail

# Run T0/T1 AST stripper & duplicate/drift sieve
python3 -B -m atlas_crap_delta.cli sieve atlas_crap_delta

# Compile 3-checkpoint (t=0 -> t=1 -> t=2) delta report from an audit receipt directory
python3 -B -m atlas_crap_delta.cli three-checkpoint --audit-dir <AUDIT_DIR> --out evidence/three_checkpoint_46repo_delta.json

# Verify file integrity
sha256sum --strict -c SHA256SUMS.txt
```

---

## Limitations & Scope (`certifies_zero_unknowns: false`)

- **Not a replacement for semantic or independent blind auditing:** Across the `46` Phase-2 repos, `60.47%` (`26/43`) of initial blind-audit `FAIL` repos (`52.94%` on the `17`-repo held-out split) and `73.3%` (`22/30`) of single-file reversed mutations sit on the semantic frontier (math-washing, hidden negative results, wrong statistical formulas, unlabeled synthetic plots) that `k=0` AST/regex scanning cannot detect.
- **Immutable `0444` sealed evidence:** `4` pre-existing `C1_EXACT_ZERO_P_ROUNDING` hits in `atlas-microfiche-fleas` and `1` pre-existing `C5_INTERNAL_MOUNT_LEAK` WARN in `visual-diphthongs` reside in frozen sealed evidence files left intentionally unmodified; all writable files across all `46` repos carry `0` `k=0` `FAIL`s.
- **Non-Python languages in `ast_sieve`:** `ast_sieve.py` parses Python ASTs only; C99, CUDA (`-377` LOC in `hutter-t0-eprocess-sheaf-blind-twin`), Verilog RTL, and Lean 4 deduplication deltas are tracked from sealed receipts rather than parsed by `ast_sieve`.
- **Org-wide remote tail:** The `46` repos in `evidence/three_checkpoint_46repo_delta.json` cover the local Phase-2 `D1..D9` cohort; remaining local and remote-only repositories from the `214`-repo ledger are outside this `t = 2` evidence artifact.
