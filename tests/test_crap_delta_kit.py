"""Self-contained unit tests for atlas-crap-delta-kit (pure Python stdlib)."""

from __future__ import annotations

import json
import pathlib
import re
import subprocess
import tempfile
import unittest

import atlas_crap_delta
from atlas_crap_delta.ast_sieve import sieve_directory, strip_python_source
from atlas_crap_delta.crap_filter import naive_grep_baseline_dir, scan_directory
from atlas_crap_delta.crap_generator import evaluate_detector_on_mutations
from atlas_crap_delta.three_checkpoint import THREE_CHECKPOINT_SCHEMA

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent


class TestAtlasCrapDeltaKit(unittest.TestCase):
    def test_01_self_scan_zero_findings(self) -> None:
        rep = scan_directory(REPO_ROOT)
        self.assertFalse(rep["certifies_zero_unknowns"])
        self.assertEqual(rep["fail_count"], 0, f"Self-scan emitted FAILs: {rep['findings']}")
        self.assertEqual(rep["warn_count"], 0, f"Self-scan emitted WARNs: {rep['findings']}")
        self.assertEqual(rep["overall"], "PASS")
        self.assertLess(rep["wall_ms"], 1000.0)

    def test_02_mechanical_crap_detectors_fire_and_clean_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            # Dirty synthetic fixture: missing LICENSE, unsafe torch.load, pickle.loads, private user path, exact 0.0 p-value, hype
            (root / "README.md").write_text("# Demo\nA groundbreaking tool.\n", encoding="utf-8")
            (root / "bad.py").write_text(
                "import pickle, torch\n"
                "RAW = '" + "/" + "home/operator99/data/file.bin'\n"
                "x = pickle.loads(b'')\n"
                "y = torch.load('m.pt')\n",
                encoding="utf-8",
            )
            (root / "stats.json").write_text('{"exact_two_sided_p": 0.0}\n', encoding="utf-8")

            dirty = scan_directory(root)
            rules = set(dirty["rule_counts"].keys())
            self.assertIn("C5_MISSING_LICENSE", rules)
            self.assertIn("C5_PICKLE_LOAD", rules)
            self.assertIn("C5_UNSAFE_TORCH_LOAD", rules)
            self.assertIn("C5_HOME_PATH_LEAK", rules)
            self.assertIn("C1_EXACT_ZERO_P_ROUNDING", rules)
            self.assertIn("C4_HYPE_ADJECTIVE", rules)
            self.assertEqual(dirty["overall"], "FAIL")

            # Clean fixture: full license, safe torch.load, generic placeholder path, bounded p-value, unknowns disclosure
            (root / "LICENSE").write_text("\n".join(f"Apache-2.0 line {i}" for i in range(25)) + "\n", encoding="utf-8")
            (root / "README.md").write_text("# Demo\n`certifies_zero_unknowns: false`\nLimitations: synthetic test.\n", encoding="utf-8")
            (root / "bad.py").write_text(
                "import torch\n"
                "RAW = '/home/user/data/file.bin'\n"
                "y = torch.load('m.pt', weights_only=True)\n",
                encoding="utf-8",
            )
            (root / "stats.json").write_text('{"exact_two_sided_p": 1.2e-6}\n', encoding="utf-8")

            clean = scan_directory(root)
            self.assertEqual(clean["fail_count"], 0, clean["findings"])
            self.assertEqual(clean["warn_count"], 0, clean["findings"])
            self.assertEqual(clean["overall"], "PASS")
            # Naive grep still false-alarms on clean torch.load + /home/user!
            naive = naive_grep_baseline_dir(root)
            self.assertTrue(naive["flagged"])

    def test_03_reversed_diff_mutation_generator_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = pathlib.Path(tmp)
            env = {
                "GIT_AUTHOR_NAME": "Test",
                "GIT_AUTHOR_EMAIL": "test@example.com",
                "GIT_COMMITTER_NAME": "Test",
                "GIT_COMMITTER_EMAIL": "test@example.com",
            }
            subprocess.run(["git", "-C", str(repo), "init", "-q"], check=True)
            # Commit 1 (CRAP): missing LICENSE + unsafe torch.load + hype README
            (repo / "README.md").write_text("# Toy\nSeamless results.\n", encoding="utf-8")
            (repo / "loader.py").write_text("import torch\nx = torch.load('w.pt')\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "crap"], env=env, check=True)
            old_sha = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()

            # Commit 2 (CLEAN): add LICENSE + weights_only=True + unknowns disclosure
            (repo / "LICENSE").write_text("\n".join(f"Line {i}" for i in range(25)) + "\n", encoding="utf-8")
            (repo / "README.md").write_text("# Toy\n`certifies_zero_unknowns: false`\nLimitations: toy.\n", encoding="utf-8")
            (repo / "loader.py").write_text("import torch\nx = torch.load('w.pt', weights_only=True)\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "clean"], env=env, check=True)
            new_sha = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()

            rep = evaluate_detector_on_mutations(repo, old_sha, new_sha, repo_name="toy")
            self.assertEqual(rep["clean_control"]["overall"], "PASS")
            self.assertEqual(rep["mutations_tested"], 3)
            self.assertEqual(rep["mutations_killed_by_k0"], 3)
            self.assertEqual(rep["k0_mutation_kill_rate"], 1.0)

    def test_04_ast_sieve_strips_comments_dedups_and_catches_drift(self) -> None:
        stripped = strip_python_source('"""Docstring."""\n# comment\ndef f(x):\n    """inner"""\n    return x + 1\n')
        self.assertNotIn("Docstring", stripped)
        self.assertNotIn("# comment", stripped)
        self.assertIn("return x + 1", stripped)

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            # 4 identical copies + 1 drifted copy of a nontrivial helper + 1 alpha-renamed twin
            body_ok = (
                'def repeat_kv(hidden_states, n_rep):\n'
                '    """Massive docstring\n    line2\n    line3\n    """\n'
                '    # comment\n'
                '    b, h, s, d = hidden_states.shape\n'
                '    if n_rep == 1:\n'
                '        return hidden_states\n'
                '    x = hidden_states[:, :, None, :, :].expand(b, h, n_rep, s, d)\n'
                '    return x.reshape(b, h * n_rep, s, d)\n'
            )
            body_drift = body_ok.replace("h * n_rep", "h + n_rep")
            body_alpha = body_ok.replace("hidden_states", "tensor_in").replace("n_rep", "factor")
            for i in range(4):
                (root / f"m{i}.py").write_text(body_ok, encoding="utf-8")
            (root / "m_drift.py").write_text(body_drift, encoding="utf-8")
            (root / "m_alpha.py").write_text(body_alpha, encoding="utf-8")

            rep = sieve_directory(root, min_ast_nodes=20, compute_alpha=True)
            self.assertFalse(rep["certifies_zero_unknowns"])
            self.assertGreater(rep["loc_cut_pct"], 30.0)
            self.assertEqual(rep["nontrivial_funcs"], 6)
            self.assertEqual(rep["t0_exact_unique_funcs"], 3)  # ok, drift, alpha
            self.assertEqual(rep["t1_alpha_unique_funcs"], 2)  # ok==alpha collapsed!
            self.assertEqual(len(rep["drift_outliers_1_of_n"]), 1)
            self.assertEqual(rep["drift_outliers_1_of_n"][0]["func_name"], "repeat_kv")

    def test_05_version_matches_pyproject(self) -> None:
        toml_txt = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
        m = re.search(r'^version\s*=\s*"([^"]+)"', toml_txt, re.M)
        self.assertIsNotNone(m)
        assert m is not None
        self.assertEqual(atlas_crap_delta.__version__, m.group(1))
        self.assertEqual(atlas_crap_delta.__version__, "0.2.0")

    def test_06_three_checkpoint_46repo_evidence_schema_and_arithmetic(self) -> None:
        ev_path = REPO_ROOT / "evidence" / "three_checkpoint_46repo_delta.json"
        self.assertTrue(ev_path.is_file(), f"Missing evidence artifact: {ev_path}")
        raw = ev_path.read_text(encoding="utf-8")
        # Strictly zero host-path leaks
        self.assertIsNone(
            re.search(r"/(?:home|Users)/[A-Za-z0-9._-]+|/mnt/(?:nvme|storage[0-9a-zA-Z_-]*)", raw),
            "Host path leak detected in three_checkpoint_46repo_delta.json",
        )
        data = json.loads(raw)
        self.assertEqual(data["schema"], THREE_CHECKPOINT_SCHEMA)
        self.assertFalse(data["certifies_zero_unknowns"])

        repos = data["repos"]
        scope = data["scope"]
        t0 = data["checkpoint_t0_initial_blind_audit"]
        t1 = data["checkpoint_t1_post_remediation"]
        t2 = data["checkpoint_t2_post_phase2_decomposition"]
        batches = data["batch_summary"]
        tools = data["harvested_atomic_tools_inventory"]

        # Cohort completeness
        self.assertEqual(scope["n_repos"], 46)
        self.assertEqual(len(repos), 46)
        self.assertEqual(len({r["repo"] for r in repos}), 46)
        self.assertEqual(len(batches), 9)
        self.assertEqual(sum(b["n_repos"] for b in batches), 46)
        self.assertEqual(scope["all_t1_push_cleared"], 46)
        self.assertEqual(scope["all_t2_push_cleared"], 46)

        # Checkpoint t=0 -> t=1 -> t=2 blind-audit arithmetic
        self.assertEqual(t0["blind_audit_fail_findings"], sum(r["t0_blind_fails"] for r in repos))
        self.assertEqual(t0["blind_audit_warn_findings"], sum(r["t0_blind_warns"] for r in repos))
        self.assertEqual(
            t0["repos_with_fail"] + t0["repos_with_warn_only"] + t0["repos_pass"],
            46,
        )
        self.assertEqual(t1["blind_reaudit_fail_findings"], 0)
        self.assertEqual(t1["fail_elimination_pct"], 100.0)
        self.assertEqual(t2["blind_reaudit_fail_findings"], 0)
        self.assertEqual(t2["blind_reaudit_warn_findings"], sum(r["t2_blind_warns"] for r in repos))

        # Classification & live k=0 t=2 zero writable FAILs invariant
        cls = t2["classification"]
        self.assertEqual(cls["pushed_down"] + cls["already_minimal_atomic"], 46)
        self.assertEqual(cls["full_pushdown"] + cls["targeted_micro_pushdown"], cls["pushed_down"])
        self.assertEqual(cls["pushed_down"], sum(1 for r in repos if r["classification"] == "PUSHED_DOWN"))
        self.assertEqual(cls["already_minimal_atomic"], sum(1 for r in repos if r["classification"] == "ALREADY_MINIMAL_ATOMIC"))

        live_t2 = t2["live_k0_scan_t2"]
        self.assertEqual(live_t2["writable_fail_findings"], 0)
        self.assertEqual(live_t2["writable_fail_repos"], 0)
        self.assertEqual(
            live_t2["preexisting_sealed_0444_fail_findings"],
            sum(r["k0_scan_t2"]["sealed_0444_fail_count"] for r in repos),
        )
        self.assertEqual(live_t2["warn_findings"], sum(r["k0_scan_t2"]["warn_count"] for r in repos))

        # AST sieve t=1 -> t=2 delta arithmetic
        sv1 = t1["ast_sieve_t1"]
        sv2 = t2["ast_sieve_t2"]
        svd = t2["ast_sieve_delta_t1_to_t2"]
        self.assertEqual(sv1["t0_exact_dup_funcs"], sum(r["sieve_t1"]["t0_exact_dup_funcs"] for r in repos))
        self.assertEqual(sv2["t0_exact_dup_funcs"], sum(r["sieve_t2"]["t0_exact_dup_funcs"] for r in repos))
        self.assertEqual(svd["t0_exact_dup_funcs"], sv2["t0_exact_dup_funcs"] - sv1["t0_exact_dup_funcs"])
        self.assertEqual(svd["t1_alpha_dup_funcs"], sv2["t1_alpha_dup_funcs"] - sv1["t1_alpha_dup_funcs"])
        self.assertEqual(svd["drift_outliers_1_of_n"], sv2["drift_outliers_1_of_n"] - sv1["drift_outliers_1_of_n"])
        self.assertEqual(svd["raw_loc"], sv2["raw_loc"] - sv1["raw_loc"])
        self.assertLess(svd["t0_exact_dup_funcs"], 0)
        self.assertEqual(sv2["drift_outliers_1_of_n"], 0)

        # Batch summary consistency
        self.assertEqual(sum(b["t0_blind_fails"] for b in batches), t0["blind_audit_fail_findings"])
        self.assertEqual(sum(b["t2_writable_k0_fails"] for b in batches), 0)
        self.assertEqual(sum(b["sieve_exact_dup_delta"] for b in batches), svd["t0_exact_dup_funcs"])

        # Harvested atomic tools inventory consistency
        self.assertEqual(
            tools["total_tools"],
            sum(len(v) for v in tools["tools_by_tier"].values()),
        )
        for tier, cnt in tools["counts_by_tier"].items():
            self.assertEqual(cnt, len(tools["tools_by_tier"][tier]))
            self.assertGreater(cnt, 0)

        # Self-package AST sieve invariant: 0 exact & 0 alpha duplicate functions
        pkg_sieve = sieve_directory(REPO_ROOT / "atlas_crap_delta")
        self.assertEqual(pkg_sieve["t0_exact_dup_funcs"], 0)
        self.assertEqual(pkg_sieve["t1_alpha_dup_funcs"], 0)


if __name__ == "__main__":
    unittest.main()
