"""T0/T1 pure-stdlib pre-LLM AST stripper, exact/alpha-normalized deduplicator, and 1-of-N drift sieve.

Zero external dependencies, zero LLM tokens, zero pickle.
Strips comments, docstrings, and blank formatting noise via Python's own `ast` parser,
then clusters functions by:
  - T0 exact normalized-body AST SHA-256 (identical logic across renamed functions)
  - T1 alpha-normalized structural AST SHA-256 (same control/math skeleton with renamed local identifiers)
Surfaces 1-of-N copy-drift anomalies where a majority of copies share one body and a small minority diverges.
"""

from __future__ import annotations

import ast
import collections
import hashlib
import json
import pathlib
import time
from typing import Any


SKIP_DIRS = {
    ".git",
    "__pycache__",
    ".venv",
    "venv",
    "node_modules",
    ".mypy_cache",
    ".pytest_cache",
    "dist",
    "build",
}


class _AlphaNormalizer(ast.NodeTransformer):
    """Rename non-attribute local variable identifiers deterministically to expose structural twins."""

    def __init__(self) -> None:
        self._map: dict[str, str] = {}

    def _slot(self, name: str) -> str:
        if name in ("self", "cls", "None", "True", "False", "len", "range", "isinstance", "int", "float", "str", "bool", "list", "dict", "tuple", "set", "super", "type", "zip", "enumerate", "min", "max", "sum", "abs"):
            return name
        if name not in self._map:
            self._map[name] = f"v{len(self._map)}"
        return self._map[name]

    def visit_arg(self, node: ast.arg) -> ast.AST:
        node.arg = self._slot(node.arg)
        node.annotation = None
        return node

    def visit_Name(self, node: ast.Name) -> ast.AST:
        if isinstance(node.ctx, (ast.Store, ast.Load, ast.Del)):
            # Preserve uppercase/module-like identifiers or known library roots
            if node.id and not node.id[0].isupper() and node.id not in ("torch", "nn", "F", "math", "os", "sys", "json", "warnings", "logger"):
                node.id = self._slot(node.id)
        return node


def strip_docstrings_and_annotations(tree: ast.AST, strip_annotations: bool = False) -> ast.AST:
    """Remove module/class/function docstrings in-place (preserving executable AST semantics)."""
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            if (
                node.body
                and isinstance(node.body[0], ast.Expr)
                and isinstance(node.body[0].value, ast.Constant)
                and isinstance(node.body[0].value.value, str)
            ):
                node.body = node.body[1:] or [ast.Pass()]
            if strip_annotations and isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                node.returns = None
    return tree


def strip_python_source(src: str) -> str:
    """Strip comments, docstrings, and blank formatting noise via T0 AST round-trip."""
    tree = ast.parse(src)
    strip_docstrings_and_annotations(tree)
    return ast.unparse(tree)


def _body_hash(func_node: ast.FunctionDef | ast.AsyncFunctionDef) -> str:
    clone = ast.FunctionDef(
        name="_",
        args=func_node.args,
        body=func_node.body,
        decorator_list=func_node.decorator_list,
        returns=func_node.returns,
        type_params=getattr(func_node, "type_params", []),
    )
    return hashlib.sha256(ast.dump(clone, include_attributes=False).encode("utf-8")).hexdigest()[:16]


def _alpha_hash(func_node: ast.FunctionDef | ast.AsyncFunctionDef) -> str:
    # Rebuild clean copy via unparse->parse so we never mutate caller's AST
    clone_tree = ast.parse(ast.unparse(func_node))
    fn = clone_tree.body[0]
    assert isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef))
    fn.name = "_"
    fn.returns = None
    norm = _AlphaNormalizer().visit(fn)
    return hashlib.sha256(ast.dump(norm, include_attributes=False).encode("utf-8")).hexdigest()[:16]


def sieve_directory(
    root: pathlib.Path,
    min_ast_nodes: int = 25,
    emit_stripped_dir: pathlib.Path | None = None,
    compute_alpha: bool = True,
    max_top: int = 25,
) -> dict[str, Any]:
    """Run T0/T1 AST strip, exact/alpha deduplication, and 1-of-N drift detection on a Python codebase."""
    t0 = time.perf_counter()
    root = root.resolve()
    py_files: list[pathlib.Path] = []
    for p in sorted(root.rglob("*.py")):
        if any(part in SKIP_DIRS for part in p.relative_to(root).parts):
            continue
        if p.is_file():
            py_files.append(p)

    raw_bytes = 0
    raw_lines = 0
    code_bytes = 0
    code_lines = 0
    parse_errors = 0
    copied_from_markers = 0

    total_funcs = 0
    nontrivial_funcs = 0
    nontrivial_lines = 0

    exact_counts: collections.Counter[str] = collections.Counter()
    exact_meta: dict[str, dict[str, Any]] = {}
    alpha_counts: collections.Counter[str] = collections.Counter()
    alpha_meta: dict[str, dict[str, Any]] = {}
    # Track per-function-name exact hash distributions to catch 1-of-N copy-drift anomalies
    name_to_exact: dict[str, collections.Counter[str]] = collections.defaultdict(collections.Counter)
    name_hash_examples: dict[tuple[str, str], list[str]] = collections.defaultdict(list)

    for f in py_files:
        rel = str(f.relative_to(root))
        b = f.read_bytes()
        raw_bytes += len(b)
        raw_lines += b.count(b"\n") + 1
        src = b.decode("utf-8", errors="ignore")
        copied_from_markers += src.count("# Copied from ")
        try:
            tree = ast.parse(src)
        except SyntaxError:
            parse_errors += 1
            continue
        strip_docstrings_and_annotations(tree)
        stripped = ast.unparse(tree)
        sb = stripped.encode("utf-8")
        code_bytes += len(sb)
        code_lines += sb.count(b"\n") + 1

        if emit_stripped_dir is not None:
            out_path = emit_stripped_dir / rel
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(stripped + "\n", encoding="utf-8")

        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                total_funcs += 1
                n_nodes = sum(1 for _ in ast.walk(node))
                if n_nodes < min_ast_nodes:
                    continue
                nontrivial_funcs += 1
                fl = max(1, (getattr(node, "end_lineno", 0) or 0) - (getattr(node, "lineno", 0) or 0) + 1)
                nontrivial_lines += fl
                eh = _body_hash(node)
                if exact_counts[eh] == 0:
                    exact_meta[eh] = {"name": node.name, "lines": fl, "ast_nodes": n_nodes, "sample": rel}
                exact_counts[eh] += 1
                name_to_exact[node.name][eh] += 1
                if len(name_hash_examples[(node.name, eh)]) < 3:
                    name_hash_examples[(node.name, eh)].append(rel)

                if compute_alpha:
                    ah = _alpha_hash(node)
                    if alpha_counts[ah] == 0:
                        alpha_meta[ah] = {"name": node.name, "lines": fl, "ast_nodes": n_nodes, "sample": rel}
                    alpha_counts[ah] += 1

    exact_unique_funcs = len(exact_counts)
    exact_dup_funcs = nontrivial_funcs - exact_unique_funcs
    exact_unique_lines = sum(exact_meta[h]["lines"] for h in exact_counts)
    exact_dup_lines = nontrivial_lines - exact_unique_lines

    alpha_unique_funcs = len(alpha_counts) if compute_alpha else None
    alpha_dup_funcs = (nontrivial_funcs - len(alpha_counts)) if compute_alpha else None
    alpha_unique_lines = sum(alpha_meta[h]["lines"] for h in alpha_counts) if compute_alpha else None

    # 1-of-N drift outliers: same function name appears >= 5 times, dominant exact body holds >= 60%, minority variant appears 1..2 times
    drift_outliers: list[dict[str, Any]] = []
    for fname, dist in name_to_exact.items():
        if fname in ("__init__", "forward", "__call__", "from_pretrained", "prepare_inputs_for_generation"):
            continue
        tot_n = sum(dist.values())
        if tot_n < 5 or len(dist) < 2:
            continue
        top_h, top_cnt = dist.most_common(1)[0]
        if top_cnt / tot_n >= 0.60:
            minorities = [(h, c) for h, c in dist.items() if h != top_h and c <= 2]
            if minorities:
                drift_outliers.append({
                    "func_name": fname,
                    "total_copies": tot_n,
                    "dominant_count": top_cnt,
                    "dominant_hash": top_h,
                    "dominant_sample": name_hash_examples[(fname, top_h)][0],
                    "minority_variants": [
                        {"hash": h, "count": c, "samples": name_hash_examples[(fname, h)]}
                        for h, c in minorities[:5]
                    ],
                })
    drift_outliers.sort(key=lambda x: (-x["dominant_count"], x["func_name"]))

    wall_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return {
        "schema": "atlas_ast_sieve_report/v1",
        "certifies_zero_unknowns": False,
        "root_name": root.name,
        "py_files": len(py_files),
        "parse_errors": parse_errors,
        "copied_from_markers": copied_from_markers,
        "wall_ms": wall_ms,
        "raw_loc": raw_lines,
        "raw_bytes": raw_bytes,
        "stripped_loc": code_lines,
        "stripped_bytes": code_bytes,
        "loc_cut_pct": round(100.0 * (1.0 - code_lines / max(1, raw_lines)), 2),
        "bytes_cut_pct": round(100.0 * (1.0 - code_bytes / max(1, raw_bytes)), 2),
        "total_funcs": total_funcs,
        "nontrivial_funcs": nontrivial_funcs,
        "nontrivial_lines": nontrivial_lines,
        "t0_exact_unique_funcs": exact_unique_funcs,
        "t0_exact_dup_funcs": exact_dup_funcs,
        "t0_exact_dup_pct": round(100.0 * exact_dup_funcs / max(1, nontrivial_funcs), 2),
        "t0_exact_dup_lines": exact_dup_lines,
        "t1_alpha_unique_funcs": alpha_unique_funcs,
        "t1_alpha_dup_funcs": alpha_dup_funcs,
        "t1_alpha_dup_pct": round(100.0 * (alpha_dup_funcs or 0) / max(1, nontrivial_funcs), 2) if compute_alpha else None,
        "t1_alpha_unique_lines": alpha_unique_lines,
        "top_exact_duplicates": [
            {"count": cnt, "hash": h, **exact_meta[h]}
            for h, cnt in exact_counts.most_common(max_top)
            if cnt > 1
        ],
        "drift_outliers_1_of_n": drift_outliers[:max_top],
    }


def main_cli(argv: list[str] | None = None) -> int:
    import argparse
    p = argparse.ArgumentParser(description="T0/T1 pre-LLM AST stripper & duplicate/drift sieve")
    p.add_argument("target", help="Directory to sieve")
    p.add_argument("--min-nodes", type=int, default=25)
    p.add_argument("--no-alpha", action="store_true")
    p.add_argument("--emit-stripped", type=str, default=None, help="Optional output directory for stripped code-only .py mirror")
    p.add_argument("--out", type=str, default=None)
    args = p.parse_args(argv)
    rep = sieve_directory(
        pathlib.Path(args.target),
        min_ast_nodes=args.min_nodes,
        emit_stripped_dir=pathlib.Path(args.emit_stripped) if args.emit_stripped else None,
        compute_alpha=not args.no_alpha,
    )
    txt = json.dumps(rep, indent=2) + "\n"
    if args.out:
        pathlib.Path(args.out).write_text(txt, encoding="utf-8")
    else:
        print(txt, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main_cli())
