"""atlas-crap-delta-kit: From-zero atomic stdlib PVF-World crap filter, delta measurer, and reversed-diff mutation generator.

certifies_zero_unknowns = False
"""

from .ast_sieve import sieve_directory, strip_python_source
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
from .three_checkpoint import (
    THREE_CHECKPOINT_SCHEMA,
    compile_three_checkpoint_report,
    sieve_git_revision,
)

__all__ = [
    "BENCHMARK_SCHEMA",
    "FILTER_SCHEMA",
    "GENERATOR_SCHEMA",
    "THREE_CHECKPOINT_SCHEMA",
    "Finding",
    "MutationCase",
    "PairedRepoRecord",
    "compile_three_checkpoint_report",
    "evaluate_detector_on_mutations",
    "evaluate_paired_repos",
    "extract_reversed_mutations",
    "load_paired_records_from_audit_dir",
    "naive_grep_baseline_dir",
    "scan_directory",
    "scan_git_revision",
    "sieve_directory",
    "sieve_git_revision",
    "strip_python_source",
]
__version__ = "0.2.0"
