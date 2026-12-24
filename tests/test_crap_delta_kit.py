"""Self-contained unit tests for atlas-crap-delta-kit (pure Python stdlib)."""

from __future__ import annotations

import pathlib
import subprocess
import tempfile
import unittest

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


if __name__ == "__main__":
    unittest.main()
