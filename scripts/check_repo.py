#!/usr/bin/env python3
"""Repository QA checks for the XDR IR KQL runbook.

Runs from any working directory. Standard library only.
Exit code 0 means no hard failures; warnings do not fail the run.
"""
from __future__ import annotations

import re
import subprocess
import sys
import unicodedata
from pathlib import Path
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
KQL_DIR = ROOT / "kql"

REQUIRED_FILES = [
    "README.md",
    "docs/QUERY_AUTHORING_STANDARD.md",
    "docs/IR_RUNBOOK.md",
    "docs/XDR_TELEMETRY_AND_SCHEMA.md",
    "kql/README.md",
    "schema/xdr_tables.json",
    "scripts/validate_kql.py",
    "scripts/catalog.py",
    "intel/README.md",
    "intel/ioc_template.csv",
]

SCAN_SUFFIXES = {".md", ".kql"}
SKIP_DIRS = {".git", "__pycache__"}
REFERENCE_DOCS = ("QUERY_INDEX.md", "QUERY_TAGS.md", "MITRE_COVERAGE.md", "QUERY_PROGRESSION.md")
MAX_DETAIL_LINES = 25

LINK_RE = re.compile(r"!?\[[^\]]*\]\(([^)]+)\)")
REF_RE = re.compile(r"^\s*\[[^\]]+\]:\s*(\S+)")
SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
EM_DASH = "\u2014"
EN_DASH = "\u2013"
ZERO_WIDTH = {"\u200b", "\u200c", "\u200d", "\u2060", "\ufeff"}


def rel(path: Path) -> str:
    return path.relative_to(ROOT).as_posix()


def is_non_ascii_punctuation(ch: str) -> bool:
    if ord(ch) <= 127:
        return False
    if ch in (EM_DASH, EN_DASH):
        return True
    if ch in ZERO_WIDTH:
        return True
    category = unicodedata.category(ch)
    return category.startswith("P") or category.startswith("S") or category.startswith("Z")


def check_required_files(results: list) -> None:
    missing = [name for name in REQUIRED_FILES if not (ROOT / name).is_file()]
    present = len(REQUIRED_FILES) - len(missing)
    license_note = "LICENSE present" if (ROOT / "LICENSE").is_file() else "LICENSE absent (optional)"
    if missing:
        results.append((
            "FAIL",
            "Required files",
            f"{present}/{len(REQUIRED_FILES)} present, missing: {', '.join(missing)}; {license_note}",
            [],
        ))
    else:
        results.append((
            "PASS",
            "Required files",
            f"{present}/{len(REQUIRED_FILES)} present; {license_note}",
            [],
        ))


def check_validator(results: list) -> None:
    validator = SCRIPTS / "validate_kql.py"
    if not validator.is_file():
        results.append(("FAIL", "KQL validator", "scripts/validate_kql.py not found", []))
        return
    try:
        proc = subprocess.run(
            [sys.executable, str(validator), "--quiet"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=180,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        results.append(("FAIL", "KQL validator", f"could not run: {exc}", []))
        return
    stdout = (proc.stdout or "").strip()
    stderr = (proc.stderr or "").strip()
    lines = [line for line in stdout.splitlines() if line.strip()]
    summary = lines[-1] if lines else (stderr.splitlines()[-1] if stderr else f"exit={proc.returncode}")
    errors = [line for line in lines if "ERROR" in line]
    if proc.returncode == 0 and not errors:
        results.append(("PASS", "KQL validator", summary, []))
    else:
        if not errors and stderr:
            errors = stderr.splitlines()
        results.append(("FAIL", "KQL validator", summary, errors))


def check_ascii_punctuation(results: list) -> None:
    files = sorted(
        p for p in ROOT.rglob("*")
        if p.is_file() and p.suffix.lower() in SCAN_SUFFIXES and not any(part in SKIP_DIRS for part in p.parts)
    )
    hits: list[str] = []
    for path in files:
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError as exc:
            hits.append(f"{rel(path)}:1: invalid UTF-8 ({exc})")
            continue
        for lineno, line in enumerate(text.splitlines(), start=1):
            for colno, ch in enumerate(line, start=1):
                if is_non_ascii_punctuation(ch):
                    name = unicodedata.name(ch, "UNKNOWN")
                    hits.append(f"{rel(path)}:{lineno}:{colno}: U+{ord(ch):04X} {name}")
    if hits:
        results.append(("FAIL", "ASCII punctuation", f"{len(hits)} finding(s) across {len(files)} file(s)", hits))
    else:
        results.append(("PASS", "ASCII punctuation", f"{len(files)} markdown and KQL files clean", []))


def strip_inline_code(line: str) -> str:
    return re.sub(r"`[^`]*`", "", line)


def extract_link_targets(line: str) -> list[str]:
    targets: list[str] = []
    for match in LINK_RE.finditer(line):
        raw = match.group(1).strip()
        if raw.startswith("<") and ">" in raw:
            raw = raw[1:raw.index(">")]
        else:
            raw = raw.split()[0] if raw.split() else raw
        targets.append(raw.strip())
    ref = REF_RE.match(line)
    if ref:
        targets.append(ref.group(1).strip())
    return targets


def check_markdown_links(results: list) -> None:
    md_files = sorted(
        p for p in ROOT.rglob("*.md")
        if p.is_file() and not any(part in SKIP_DIRS for part in p.parts)
    )
    checked = 0
    broken: list[str] = []
    for path in md_files:
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        in_fence = False
        for lineno, raw_line in enumerate(text.splitlines(), start=1):
            stripped = raw_line.lstrip()
            if stripped.startswith("```") or stripped.startswith("~~~"):
                in_fence = not in_fence
                continue
            if in_fence:
                continue
            for target in extract_link_targets(strip_inline_code(raw_line)):
                if not target or target.startswith("#"):
                    continue
                if SCHEME_RE.match(target):
                    continue
                path_part = target.split("#", 1)[0].split("?", 1)[0]
                if not path_part:
                    continue
                checked += 1
                decoded = unquote(path_part)
                if decoded.startswith("/"):
                    candidate = ROOT / decoded.lstrip("/")
                else:
                    candidate = path.parent / decoded
                if not candidate.exists():
                    broken.append(f"{rel(path)}:{lineno}: {target}")
    if broken:
        results.append(("FAIL", "Markdown links", f"{len(broken)} broken of {checked} relative link(s)", broken))
    else:
        results.append(("PASS", "Markdown links", f"{checked} relative link(s) checked", []))


def collect_query_ids() -> list[str]:
    sys.path.insert(0, str(SCRIPTS))
    try:
        import validate_kql  # type: ignore
    finally:
        if sys.path and sys.path[0] == str(SCRIPTS):
            sys.path.pop(0)
    schema = validate_kql.load_schema(ROOT / "schema" / "xdr_tables.json")
    ids: list[str] = []
    for path in validate_kql.discover_files(KQL_DIR):
        queries, _ = validate_kql.parse_file(path, schema)
        ids.extend(query.query_id for query in queries)
    return sorted(set(ids))


def check_generated_docs(results: list) -> None:
    try:
        sys.path.insert(0, str(SCRIPTS))
        import generate_docs  # type: ignore

        files = generate_docs.load_queries(ROOT)
        expected = {
            "docs/QUERY_INDEX.md": generate_docs.render_query_index(files),
            "docs/QUERY_TAGS.md": generate_docs.render_query_tags(files),
            "docs/MITRE_COVERAGE.md": generate_docs.render_mitre_coverage(files),
            "docs/QUERY_PROGRESSION.md": generate_docs.render_query_progression(files),
            "kql/README.md": generate_docs.render_kql_readme(files),
        }
    except Exception as exc:  # noqa: BLE001
        results.append(("FAIL", "Generated docs freshness", f"could not render expected docs: {exc}", []))
        return
    finally:
        if sys.path and sys.path[0] == str(SCRIPTS):
            sys.path.pop(0)
    stale: list[str] = []
    for rel_name, content in expected.items():
        path = ROOT / rel_name
        if not path.is_file() or path.read_text(encoding="utf-8") != content:
            stale.append(rel_name)
    if stale:
        results.append(("FAIL", "Generated docs freshness", f"stale files: {', '.join(stale)}; run python scripts/generate_docs.py", []))
    else:
        results.append(("PASS", "Generated docs freshness", "QUERY_INDEX.md, QUERY_TAGS.md, MITRE_COVERAGE.md, QUERY_PROGRESSION.md, and kql/README.md match generator output", []))


def check_reference_docs(results: list) -> None:
    try:
        ids = collect_query_ids()
    except Exception as exc:  # noqa: BLE001
        results.append(("FAIL", "Query ID coverage", f"could not load queries: {exc}", []))
        return
    if not ids:
        results.append(("FAIL", "Query ID coverage", "no query IDs discovered in kql/", []))
        return
    for doc_name in REFERENCE_DOCS:
        doc_path = ROOT / "docs" / doc_name
        label = f"docs/{doc_name} coverage"
        if not doc_path.is_file():
            results.append(("WARN", label, "document not generated yet; run docs generation later", []))
            continue
        text = doc_path.read_text(encoding="utf-8", errors="replace")
        missing = [
            qid for qid in ids
            if not re.search(r"(?<![\d.])" + re.escape(qid) + r"(?![\d.])", text)
        ]
        if missing:
            preview = ", ".join(missing[:12])
            if len(missing) > 12:
                preview += f", ... ({len(missing) - 12} more)"
            results.append((
                "FAIL",
                label,
                f"missing {len(missing)} of {len(ids)} query IDs: {preview}",
                [],
            ))
        else:
            results.append(("PASS", label, f"all {len(ids)} query IDs present", []))


def main() -> int:
    results: list[tuple[str, str, str, list[str]]] = []
    check_required_files(results)
    check_validator(results)
    check_generated_docs(results)
    check_ascii_punctuation(results)
    check_markdown_links(results)
    check_reference_docs(results)

    print(f"Repo QA: {ROOT}")
    failures = 0
    warnings = 0
    for status, label, detail, details in results:
        if status == "FAIL":
            failures += 1
        elif status == "WARN":
            warnings += 1
        print(f"[{status}] {label}" + (f": {detail}" if detail else ""))
        for line in details[:MAX_DETAIL_LINES]:
            print(f"    {line}")
        if len(details) > MAX_DETAIL_LINES:
            print(f"    ... and {len(details) - MAX_DETAIL_LINES} more")
    verdict = "PASS" if failures == 0 else "FAIL"
    print(f"RESULT: {verdict} ({failures} failures, {warnings} warnings)")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
