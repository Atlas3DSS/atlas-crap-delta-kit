"""atlas-crap-delta-kit: From-zero atomic stdlib PVF-World crap filter, delta measurer, and reversed-diff mutation generator.

certifies_zero_unknowns = False
"""

from .crap_filter import (
    FILTER_SCHEMA,
    Finding,
    naive_grep_baseline_dir,
    scan_directory,
    scan_git_revision,
)
from .crap_generator import (
    GENERATOR_SCHEMA,
    MutationCase,
    evaluate_detector_on_mutations,
    extract_reversed_mutations,
)
from .delta_corpus import (
    BENCHMARK_SCHEMA,
    PairedRepoRecord,
    evaluate_paired_repos,
    load_paired_records_from_audit_dir,
)

__all__ = [
    "BENCHMARK_SCHEMA",
    "FILTER_SCHEMA",
    "GENERATOR_SCHEMA",
    "Finding",
    "MutationCase",
    "PairedRepoRecord",
    "evaluate_detector_on_mutations",
    "evaluate_paired_repos",
    "extract_reversed_mutations",
    "load_paired_records_from_audit_dir",
    "naive_grep_baseline_dir",
    "scan_directory",
    "scan_git_revision",
]
__version__ = "0.1.0"
