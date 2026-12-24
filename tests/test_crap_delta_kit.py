"""Self-contained unit tests for atlas-crap-delta-kit (pure Python stdlib)."""

from __future__ import annotations

import pathlib
import subprocess
import tempfile
import unittest

from atlas_crap_delta.ast_sieve import sieve_directory, strip_python_source
from atlas_crap_delta.crap_filter import naive_grep_baseline_dir, scan_directory
from atlas_crap_delta.crap_generator import evaluate_detector_on_mutations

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


if __name__ == "__main__":
    unittest.main()
