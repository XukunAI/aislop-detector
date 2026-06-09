# filename: aislop_detector.py
"""
aislop-detector: A CLI tool that flags suspicious AI-generated code patterns
in a local directory or git repo before code review.

Detects: dead code, duplicated logic, inconsistent style, verbose comments,
and TODOs in boilerplate. Outputs JSON and a human-readable table.

Usage:
    python aislop_detector.py [PATH] [--watch] [--baseline FILE]
"""

import argparse
import ast
import hashlib
import json
import re
import sys
import time
from collections import defaultdict
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Iterable

# ---------- Configuration ----------

PY_EXTS = {".py"}
TEXT_EXTS = {".py", ".js", ".ts", ".jsx", ".tsx", ".go", ".rs", ".java", ".rb", ".sh", ".md", ".txt"}
TODO_PATTERN = re.compile(r"#\s*TODO[:\s]|//\s*TODO[:\s]", re.IGNORECASE)
VERBOSE_COMMENT_PATTERN = re.compile(r"^\s*(#|//).{60,}\s*$")
FUNC_DEF_PATTERN = re.compile(r"^\s*(?:def|function|func|fn)\s+([a-zA-Z_][a-zA-Z0-9_]*)", re.MULTILINE)
NAMING_SNAKE = re.compile(r"^[a-z][a-z0-9_]*$")
NAMING_CAMEL = re.compile(r"^[a-z][a-zA-Z0-9]*$")
IGNORE_DIRS = {".git", "node_modules", "__pycache__", "venv", ".venv", "dist", "build", ".tox"}

# ---------- Data -----------

@dataclass
class Issue:
    kind: str
    file: str
    line: int
    message: str
    severity: int = 1  # 1=low, 2=med, 3=high

@dataclass
class FileReport:
    path: str
    slop_score: int = 0
    issues: list = field(default_factory=list)
    dead_funcs: list = field(default_factory=list)
    todos: int = 0
    verbose_comments: int = 0

# ---------- Analyzers ----------

def iter_files(root: Path) -> Iterable[Path]:
    for p in root.rglob("*"):
        if p.is_file() and p.suffix.lower() in TEXT_EXTS:
            if not any(part in IGNORE_DIRS for part in p.parts):
                yield p

def hash_blocks(text: str, size: int = 6) -> list:
    lines = [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith(("#", "//"))]
    return [hashlib.md5("\n".join(lines[i:i + size]).encode()).hexdigest()[:10]
            for i in range(len(lines) - size + 1)]

def analyze_python(path: Path, text: str, report: FileReport) -> set:
    funcs = set()
    try:
        tree = ast.parse(text)
    except SyntaxError:
        report.issues.append(Issue("syntax", str(path), 1, "Could not parse Python file", 3))
        return funcs
    defined = {(n.name, n.lineno) for n in ast.walk(tree)
               if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
    called = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name):
            called.add(n.func.id)
        if isinstance(n, ast.Attribute):
            called.add(n.attr)
    for name, ln in defined:
        if name not in called and not name.startswith("_"):
            report.dead_funcs.append(name)
            report.issues.append(Issue("dead-code", str(path), ln, f"Unused function '{name}'", 3))
        funcs.add(name)
    # Naming style
    for name, _ in defined:
        if not (NAMING_SNAKE.match(name) or name.startswith("__")):
            report.issues.append(Issue("naming", str(path), 0, f"Non-snake-case function '{name}'", 1))
    return funcs

def analyze_text(path: Path, text: str, report: FileReport) -> None:
    for m in TODO_PATTERN.finditer(text):
        line = text[:m.start()].count("\n") + 1
        report.todos += 1
        report.issues.append(Issue("todo", str(path), line, "TODO left in code", 1))
    for m in VERBOSE_COMMENT_PATTERN.finditer(text):
        line = text[:m.start()].count("\n") + 1
        report.verbose_comments += 1
        report.issues.append(Issue("verbose-comment", str(path), line, "Overly verbose comment", 1))

def score(report: FileReport) -> None:
    s = 0
    s += len(report.dead_funcs) * 15
    s += report.todos * 5
    s += report.verbose_comments * 2
    s += sum(i.severity for i in report.issues if i.kind == "naming")
    s += sum(i.severity * 3 for i in report.issues if i.kind == "syntax")
    report.slop_score = min(100, s)

# ---------- Duplication across files ----------

def find_duplicates(root: Path) -> list:
    bucket = defaultdict(list)
    for p in iter_files(root):
        try:
            text = p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for h in hash_blocks(text):
            bucket[h].append(str(p))
    dups = []
    for h, files in bucket.items():
        uniq = sorted(set(files))
        if len(uniq) >= 2:
            dups.append((h, uniq))
    return dups[:50]

# ---------- Reporting ----------

def render_table(reports: list, dups: list) -> str:
    rows = ["FILE                          SCORE  ISSUES  DEAD  TODOS"]
    rows.append("-" * 64)
    for r in sorted(reports, key=lambda x: -x.slop_score)[:20]:
        rows.append(f"{Path(r.path).name[:30]:<30} {r.slop_score:>5}  {len(r.issues):>6}  {len(r.dead_funcs):>4}  {r.todos:>5}")
    rows.append("")
    rows.append(f"Duplicate blocks: {len(dups)}")
    for h, files in dups[:10]:
        rows.append(f"  [{h}] -> {', '.join(Path(f).name for f in files)}")
    return "\n".join(rows)

def write_report(reports: list, dups: list, out_dir: Path) -> None:
    payload = {
        "files": [asdict(r) for r in reports],
        "duplicates": [{"hash": h, "files": f} for h, f in dups],
        "summary": {
            "total_files": len(reports),
            "high_slop": sum(1 for r in reports if r.slop_score >= 50),
        },
    }
    out_dir.mkdir(exist_ok=True)
    (out_dir / "aislop-report.json").write_text(json.dumps(payload, indent=2))
    (out_dir / "aislop-report.txt").write_text(render_table(reports, dups))

# ---------- Main ----------

def scan(root: Path) -> tuple:
    reports, all_funcs = [], defaultdict(set)
    for p in iter_files(root):
        try:
            text = p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        rep = FileReport(path=str(p))
        if p.suffix.lower() in PY_EXTS:
            funcs = analyze_python(p, text, rep)
            all_funcs[p.suffix].update(funcs)
        analyze_text(p, text, rep)
        score(rep)
        reports.append(rep)
    dups = find_duplicates(root)
    return reports, dups

def load_baseline(path: Path) -> set:
    if not path or not path.exists():
        return set()
    return {str(p) for p in json.loads(path.read_text()).get("ignored", [])}

def main() -> int:
    ap = argparse.ArgumentParser(prog="aislop-detector", description=__doc__)
    ap.add_argument("path", nargs="?", default=".", help="Path to scan")
    ap.add_argument("--watch", action="store_true", help="Re-scan every 3s")
    ap.add_argument("--baseline", type=Path, help="JSON file with ignored paths")
    ap.add_argument("--out", type=Path, default=Path(".aislop"), help="Output dir")
    args = ap.parse_args()
    root = Path(args.path).resolve()
    if not root.exists():
        print(f"Path not found: {root}", file=sys.stderr)
        return 2
    ignored = load_baseline(args.baseline)
    def run_once() -> tuple:
        reports, dups = scan(root)
        reports = [r for r in reports if r.path not in ignored]
        write_report(reports, dups, args.out)
        return reports, dups
    reports, dups = run_once()
    print(render_table(reports, dups))
    high = sum(1 for r in reports if r.slop_score >= 50)
    if args.watch:
        print(f"\n[watch mode] re-scanning every 3s — Ctrl+C to stop")
        try:
            while True:
                time.sleep(3)
                reports, dups = run_once()
                print("\n" + render_table(reports, dups))
        except KeyboardInterrupt:
            print("\nstopped.")
    return 1 if high > 0 else 0

if __name__ == "__main__":
    sys.exit(main())