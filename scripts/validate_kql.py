#!/usr/bin/env python3
"""Static validation for the XDR IR KQL runbook.

Checks query headers, IDs, tiers, classification rules, table references,
balanced delimiters, and common KQL hygiene issues. This is a static linter,
not a live Advanced Hunting execution test.

Exit codes:
  0 = no errors
  1 = structural or content errors
  2 = usage or schema load error
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable


ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = ROOT / "schema" / "xdr_tables.json"
KQL_DIR = ROOT / "kql"

QUERY_RE = re.compile(r"^// Query (\d+)\.(\d+)(?: \[Tier (\d+)\])?:\s*(.+?)\s*$")
SECTION_RE = re.compile(r"^// SECTION (\d+):\s*(.+?)\s*$")
META_RE = {
    "classification": re.compile(r"^// Classification:\s*(.+?)\s*$"),
    "catches": re.compile(r"^// What it catches:\s*(.+?)\s*$"),
    "mitre": re.compile(r"^// MITRE ATT&CK:\s*(.+?)\s*$"),
    "tuning": re.compile(r"^// Tuning:\s*(.+?)\s*$"),
    "tags": re.compile(r"^// Tags:\s*(.+?)\s*$"),
    "search_terms": re.compile(r"^// Search terms:\s*(.+?)\s*$"),
}
TABLE_PREFIX_RE = re.compile(
    r"\b(Device[A-Za-z0-9]+|Email[A-Za-z0-9]+|Identity[A-Za-z0-9]+|Cloud[A-Za-z0-9]+|"
    r"AAD[A-Za-z0-9]+|Entra[A-Za-z0-9]+|Message[A-Za-z0-9]+|Alert[A-Za-z0-9]+|"
    r"Behavior[A-Za-z0-9]+|Campaign[A-Za-z0-9]+|Url[A-Za-z0-9]+|Exposure[A-Za-z0-9]+|"
    r"Graph[A-Za-z0-9]+|OAuth[A-Za-z0-9]+|Agents[A-Za-z0-9]+|Call[A-Za-z0-9]+|"
    r"DataSecurity[A-Za-z0-9]+|Disruption[A-Za-z0-9]+|FileMalicious[A-Za-z0-9]+)"
)
BUILTINS = {
    "Timestamp", "DeviceId", "DeviceName", "ReportId", "ActionType", "AdditionalFields",
    "AccountName", "AccountDomain", "AccountSid", "AccountUpn", "AccountObjectId",
    "RemoteIP", "RemotePort", "RemoteUrl", "LocalIP", "LocalPort", "Protocol",
    "FileName", "FolderPath", "SHA1", "SHA256", "MD5", "FileSize",
    "InitiatingProcessFileName", "InitiatingProcessFolderPath", "InitiatingProcessCommandLine",
    "InitiatingProcessId", "InitiatingProcessParentFileName", "InitiatingProcessParentId",
    "ProcessCommandLine", "ProcessId", "ProcessCreationTime", "ProcessUniqueId",
    "InitiatingProcessUniqueId", "InitiatingProcessSHA1", "InitiatingProcessSHA256",
    "InitiatingProcessMD5", "InitiatingProcessAccountName", "InitiatingProcessAccountDomain",
    "InitiatingProcessAccountSid", "InitiatingProcessAccountUpn", "InitiatingProcessAccountObjectId",
    "LogonId", "LogonType", "AlertId", "Title", "Severity", "ServiceSource", "DetectionSource",
    "AttackTechniques", "NetworkMessageId", "RecipientEmailAddress", "SenderFromAddress",
    "Subject", "Url", "UrlDomain", "ThreatTypes", "ThreatNames", "DetectionMethods",
    "Application", "ApplicationId", "IPAddress", "Country", "UserAgent", "ActionType",
}


@dataclass
class Issue:
    path: str
    query: str | None
    level: str
    code: str
    message: str

    def render(self) -> str:
        loc = f"{self.path}"
        if self.query:
            loc += f" [Query {self.query}]"
        return f"{loc}: {self.level} {self.code}: {self.message}"


@dataclass
class Query:
    file: str
    query_id: str
    tier: int | None
    title: str
    classification: str = ""
    catches: str = ""
    mitre: str = ""
    tuning: str = ""
    tags: str = ""
    search_terms: str = ""
    section: str = ""
    inline_comments: int = 0
    text: str = ""
    line: int = 0
    issues: list[Issue] = field(default_factory=list)


def load_schema(path: Path) -> dict[str, set[str]]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    tables = raw.get("tables", raw)
    out: dict[str, set[str]] = {}
    for name, info in tables.items():
        cols = info.get("columns", []) if isinstance(info, dict) else []
        if isinstance(cols, dict):
            cols = list(cols)
        out[name] = {c["name"] for c in cols if isinstance(c, dict) and "name" in c}
    return out


def parse_file(path: Path, schema: dict[str, set[str]]) -> tuple[list[Query], list[Issue]]:
    issues: list[Issue] = []
    raw_lines = path.read_text(encoding="utf-8").splitlines()
    section_by_line: dict[int, str] = {}
    current_section = ""
    for lineno, line in enumerate(raw_lines, start=1):
        sm = SECTION_RE.match(line)
        if sm:
            current_section = f"{sm.group(1)}. {sm.group(2).strip()}"
        section_by_line[lineno] = current_section
    blocks: list[tuple[int, list[str]]] = []
    current: list[str] | None = None
    current_start = 0
    for lineno, line in enumerate(raw_lines, start=1):
        if QUERY_RE.match(line):
            if current is not None:
                blocks.append((current_start, current))
            current = [line]
            current_start = lineno
        elif current is not None:
            current.append(line)
    if current is not None:
        blocks.append((current_start, current))

    queries: list[Query] = []
    file_num = int(path.name[:2])
    for start, lines in blocks:
        m = QUERY_RE.match(lines[0])
        assert m
        file_part, sub, tier_s, title = m.groups()
        q = Query(
            file=path.name,
            query_id=f"{file_part}.{sub}",
            tier=int(tier_s) if tier_s else None,
            title=title.strip(),
            section=section_by_line.get(start, ""),
            line=start,
        )
        if int(file_part) != file_num:
            q.issues.append(Issue(path.name, q.query_id, "ERROR", "ID_PREFIX", f"file number {file_num} does not match query prefix {file_part}"))
        if not q.section:
            q.issues.append(Issue(path.name, q.query_id, "ERROR", "NO_SECTION", "Query is not under a // SECTION heading"))

        seen_code = False
        inline_comments = 0
        for line in lines:
            stripped_line = line.strip()
            if not stripped_line:
                continue
            if stripped_line.startswith("//"):
                if seen_code:
                    inline_comments += 1
            else:
                seen_code = True
        q.inline_comments = inline_comments

        # Metadata lines until first non-comment code line.
        meta_lines: list[str] = []
        text_start_idx = len(lines)
        for idx, line in enumerate(lines[1:], start=1):
            if line.startswith("//"):
                meta_lines.append(line)
                continue
            if line.strip() == "":
                continue
            text_start_idx = idx
            break
        for line in meta_lines:
            c = META_RE["classification"].match(line)
            if c:
                q.classification = c.group(1).strip()
            c = META_RE["catches"].match(line)
            if c:
                q.catches = c.group(1).strip()
            c = META_RE["mitre"].match(line)
            if c:
                q.mitre = c.group(1).strip()
            c = META_RE["tuning"].match(line)
            if c:
                q.tuning = c.group(1).strip()
            c = META_RE["tags"].match(line)
            if c:
                q.tags = c.group(1).strip()
            c = META_RE["search_terms"].match(line)
            if c:
                q.search_terms = c.group(1).strip()

        if q.tier not in (1, 2, 3, 4):
            q.issues.append(Issue(path.name, q.query_id, "ERROR", "TIER", "Tier must be 1, 2, 3, or 4"))
        if q.classification not in ("CustomDetection-Ready", "Hunting-Only"):
            q.issues.append(Issue(path.name, q.query_id, "ERROR", "CLASS", "Classification must be CustomDetection-Ready or Hunting-Only"))
        if not q.catches:
            q.issues.append(Issue(path.name, q.query_id, "ERROR", "CATCHES", "Missing 'What it catches' line"))
        if not q.mitre:
            q.issues.append(Issue(path.name, q.query_id, "ERROR", "MITRE", "Missing 'MITRE ATT&CK' line"))
        if not q.tuning:
            q.issues.append(Issue(path.name, q.query_id, "ERROR", "TUNING", "Missing 'Tuning' line"))
        if not q.tags:
            q.issues.append(Issue(path.name, q.query_id, "ERROR", "TAGS", "Missing 'Tags' line"))
        else:
            tag_items = [item.strip() for item in q.tags.split(",") if item.strip()]
            if len(tag_items) < 2:
                q.issues.append(Issue(path.name, q.query_id, "ERROR", "TAGS_COUNT", "Tags must contain at least two comma-separated tags"))
            invalid_tags = [item for item in tag_items if not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", item)]
            if invalid_tags:
                q.issues.append(Issue(path.name, q.query_id, "ERROR", "TAGS_FORMAT", f"Tags must be lowercase hyphenated terms: {', '.join(invalid_tags[:5])}"))
            if len(tag_items) != len(set(tag_items)):
                q.issues.append(Issue(path.name, q.query_id, "ERROR", "TAGS_DUPLICATE", "Tags contain duplicate values"))
        if not q.search_terms:
            q.issues.append(Issue(path.name, q.query_id, "ERROR", "SEARCH_TERMS", "Missing 'Search terms' line"))
        else:
            term_items = [item.strip() for item in q.search_terms.split(",") if item.strip()]
            if len(term_items) < 4:
                q.issues.append(Issue(path.name, q.query_id, "ERROR", "SEARCH_TERMS_COUNT", "Search terms must contain at least four comma-separated terms"))
            if any(len(item) > 60 for item in term_items):
                q.issues.append(Issue(path.name, q.query_id, "ERROR", "SEARCH_TERMS_LENGTH", "Each search term must be 60 characters or fewer"))
            if len(term_items) != len(set(item.lower() for item in term_items)):
                q.issues.append(Issue(path.name, q.query_id, "ERROR", "SEARCH_TERMS_DUPLICATE", "Search terms contain duplicate values"))

        # Query text is code lines after metadata, excluding comments and blank lines.
        code_lines = []
        for line in lines[text_start_idx:]:
            stripped = line.strip()
            if stripped.startswith("//"):
                continue
            if stripped:
                code_lines.append(line)
        q.text = "\n".join(code_lines).strip()
        if not q.text:
            q.issues.append(Issue(path.name, q.query_id, "ERROR", "EMPTY", "No executable KQL found"))

        # Balanced delimiters outside string literals and comments.
        q.issues.extend(check_balance(path.name, q))
        q.issues.extend(check_hygiene(path.name, q))
        q.issues.extend(check_tables(path.name, q, schema))
        q.issues.extend(check_classification(path.name, q, schema))
        is_complex = (
            q.tier in (3, 4)
            or bool(re.search(r"\b(join|union|materialize)\b", q.text))
            or len(re.findall(r"^\s*let\s+[A-Za-z_]\w*\s*=", q.text, re.M)) > 1
            or len(q.text.splitlines()) >= 35
        )
        if is_complex and q.inline_comments < 2:
            q.issues.append(Issue(path.name, q.query_id, "ERROR", "COMMENTS", f"Complex query requires at least two inline comments (found {q.inline_comments})"))
        issues.extend(q.issues)
        queries.append(q)
    issues.extend(check_file_banner(path, raw_lines, queries))
    return queries, issues


def check_file_banner(path: Path, raw_lines: list[str], queries: list[Query]) -> list[Issue]:
    issues: list[Issue] = []
    text = "\n".join(raw_lines)

    def require(pattern: str, code: str, message: str) -> re.Match[str] | None:
        m = re.search(pattern, text, re.M)
        if not m:
            issues.append(Issue(path.name, None, "ERROR", code, message))
        return m

    first_nonempty = next((line for line in raw_lines if line.strip()), "")
    if not first_nonempty.startswith("// ==="):
        issues.append(Issue(path.name, None, "ERROR", "BANNER_START", "File must start with a // === banner"))

    m = require(r"^// File:\s*(.+?)\s*$", "BANNER_FILE", "Missing // File: line in file banner")
    if m and m.group(1).strip() != path.name:
        issues.append(Issue(path.name, None, "ERROR", "BANNER_FILE_NAME", f"File banner names {m.group(1).strip()} but file is {path.name}"))
    require(r"^// Domain:\s*\S", "BANNER_DOMAIN", "Missing // Domain: line in file banner")
    require(r"^// Purpose:\s*\S", "BANNER_PURPOSE", "Missing // Purpose: line in file banner")
    require(r"^// Coverage:\s*\S", "BANNER_COVERAGE", "Missing // Coverage: line in file banner")
    require(r"^// Tables:\s*\S", "BANNER_TABLES", "Missing // Tables: line in file banner")
    require(r"^// Design rules:", "BANNER_DESIGN", "Missing // Design rules: block in file banner")
    require(r"^// Sections:", "BANNER_SECTIONS", "Missing // Sections: list in file banner")

    actual_cd = sum(1 for q in queries if q.classification == "CustomDetection-Ready")
    actual_hunt = sum(1 for q in queries if q.classification == "Hunting-Only")
    m = re.search(r"^// Classification summary:\s*(\d+)\s+CustomDetection-Ready,\s*(\d+)\s+Hunting-Only\.?\s*$", text, re.M)
    if not m:
        issues.append(Issue(path.name, None, "ERROR", "BANNER_CLASS", "Missing or malformed // Classification summary: <n> CustomDetection-Ready, <n> Hunting-Only."))
    elif (int(m.group(1)), int(m.group(2))) != (actual_cd, actual_hunt):
        issues.append(Issue(path.name, None, "ERROR", "BANNER_CLASS_COUNT", f"Classification summary says {m.group(1)}/{m.group(2)}, actual is {actual_cd}/{actual_hunt}"))

    actual_tiers = {t: sum(1 for q in queries if q.tier == t) for t in (1, 2, 3, 4)}
    m = re.search(r"^// Tier summary:\s*T1=(\d+),\s*T2=(\d+),\s*T3=(\d+),\s*T4=(\d+)\.?\s*$", text, re.M)
    if not m:
        issues.append(Issue(path.name, None, "ERROR", "BANNER_TIER", "Missing or malformed // Tier summary: T1=n, T2=n, T3=n, T4=n."))
    elif tuple(int(x) for x in m.groups()) != tuple(actual_tiers[t] for t in (1, 2, 3, 4)):
        issues.append(Issue(path.name, None, "ERROR", "BANNER_TIER_COUNT", "Tier summary does not match the file's query tiers"))

    sections: list[tuple[int, int, str]] = []
    for idx, line in enumerate(raw_lines):
        sm = SECTION_RE.match(line)
        if sm:
            sections.append((int(sm.group(1)), idx, sm.group(2).strip()))
    if len(sections) < 2:
        issues.append(Issue(path.name, None, "ERROR", "SECTION_COUNT", f"File needs at least two // SECTION headings (found {len(sections)})"))
    for expected, (num, idx, title) in enumerate(sections, start=1):
        if num != expected:
            issues.append(Issue(path.name, None, "ERROR", "SECTION_SEQ", f"Section numbers must start at 1 and be contiguous; found SECTION {num} where {expected} was expected"))
        window = "\n".join(raw_lines[idx + 1: idx + 5])
        covers_match = re.search(r"^// Covers:\s*(.+?)\s*$", window, re.M)
        focus_match = re.search(r"^// Focus:\s*\S", window, re.M)
        if not covers_match:
            issues.append(Issue(path.name, None, "ERROR", "SECTION_COVERS", f"SECTION {num} ({title}) is missing // Covers:"))
        if not focus_match:
            issues.append(Issue(path.name, None, "ERROR", "SECTION_FOCUS", f"SECTION {num} ({title}) is missing // Focus:"))
        if covers_match:
            end_line = sections[expected][1] + 1 if expected < len(sections) else len(raw_lines) + 1
            actual_ids = [q.query_id for q in queries if idx + 1 < q.line < end_line]
            listed_ids = [item.strip() for item in covers_match.group(1).split(",") if item.strip()]
            if set(actual_ids) != set(listed_ids):
                issues.append(Issue(path.name, None, "ERROR", "SECTION_COVERS_MISMATCH", f"SECTION {num} Covers {', '.join(listed_ids)} but section contains {', '.join(actual_ids)}"))

    banner_titles: list[tuple[int, str]] = []
    in_banner_sections = False
    for line in raw_lines:
        if line.startswith("// Sections:"):
            in_banner_sections = True
            continue
        if in_banner_sections:
            if line.strip().startswith("// ==="):
                break
            match = re.match(r"^//\s+(\d+)\.\s+(.+?)\s*$", line)
            if match:
                banner_titles.append((int(match.group(1)), match.group(2)))
            elif line.startswith("//") and not line.strip() == "//":
                continue
            elif not line.startswith("//"):
                break
    actual_titles = [(num, title) for num, _, title in sections]
    if banner_titles != actual_titles:
        issues.append(Issue(path.name, None, "ERROR", "BANNER_SECTION_LIST", f"Banner Sections list does not match // SECTION headings: banner={banner_titles} actual={actual_titles}"))
    return issues


def clean_for_balance(text: str) -> str:
    out = []
    in_str = False
    in_verbatim = False
    i = 0
    while i < len(text):
        ch = text[i]
        if not in_str and ch == "/" and i + 1 < len(text) and text[i + 1] == "/":
            # strip comment to end of line
            j = text.find("\n", i)
            if j == -1:
                break
            out.append("\n")
            i = j + 1
            continue
        if in_str:
            if ch == "\\" and not in_verbatim:
                i += 2
                continue
            if ch == '"':
                in_str = False
                in_verbatim = False
            out.append(" ")
            i += 1
            continue
        if ch == "@" and i + 1 < len(text) and text[i + 1] == '"':
            in_str = True
            in_verbatim = True
            out.append("  ")
            i += 2
            continue
        if ch == '"':
            in_str = True
            in_verbatim = False
            out.append(" ")
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def check_balance(path: str, q: Query) -> list[Issue]:
    issues: list[Issue] = []
    cleaned = clean_for_balance(q.text)
    pairs = {"(": ")", "[": "]", "{": "}"}
    stack: list[str] = []
    line = q.line
    for ch in cleaned:
        if ch == "\n":
            line += 1
        elif ch in pairs:
            stack.append(ch)
        elif ch in pairs.values():
            if not stack or pairs[stack[-1]] != ch:
                issues.append(Issue(path, q.query_id, "ERROR", "BALANCE", f"unmatched {ch!r} near line {line}"))
                break
            stack.pop()
    if stack:
        issues.append(Issue(path, q.query_id, "ERROR", "BALANCE", f"unclosed {' '.join(stack)}"))
    return issues


def check_hygiene(path: str, q: Query) -> list[Issue]:
    issues: list[Issue] = []
    t = q.text
    if re.search(r",\s*\)", t):
        issues.append(Issue(path, q.query_id, "ERROR", "TRAILING_COMMA", "Trailing comma before ')' is invalid in KQL"))
    if re.search(r"\|\s*$", t):
        issues.append(Issue(path, q.query_id, "ERROR", "TRAILING_PIPE", "Query ends with a dangling pipe"))
    if "\u2014" in t or "\u2013" in t:
        issues.append(Issue(path, q.query_id, "WARN", "NON_ASCII_DASH", "Use ASCII hyphen, not an em or en dash"))
    if "Timestamp" not in t:
        issues.append(Issue(path, q.query_id, "ERROR", "NO_TIMESTAMP", "Query has no Timestamp reference"))
    if not re.search(r"\b(ago|datetime)\s*\(", t):
        issues.append(Issue(path, q.query_id, "ERROR", "NO_TIME_FILTER", "Query has no ago() or datetime() time filter"))
    if re.search(r"\bDeviceCustomScriptEvents|SecurityAlert\b|SecurityEvent\b|SigninLogs\b|OfficeActivity\b", t):
        issues.append(Issue(path, q.query_id, "ERROR", "SENTINEL_TABLE", "Sentinel-only table detected; stay in Defender XDR schema"))
    if re.search(r"(?m)^\s*let\s+[A-Za-z_]\w*\s*=", t):
        issues.append(Issue(path, q.query_id, "ERROR", "LET_DISALLOWED", "Query uses let declarations; inline time windows, literals, and subqueries"))
    if re.search(r"\b(externaldata|materialize|evaluate)\s*\(", t):
        issues.append(Issue(path, q.query_id, "WARN", "ADVANCED_OP", "Uses a non-basic operator; verify Defender XDR support"))
    if re.search(r"\b(has|has_any)\s*\(\s*@?\"[^\"]*[\\/:.]", t):
        issues.append(Issue(path, q.query_id, "WARN", "HAS_PUNCTUATION", "has/has_any on a path or punctuation token can miss; use contains/in~"))
    return issues


def find_tables(q: Query, schema: dict[str, set[str]]) -> set[str]:
    return {name for name in schema if re.search(rf"\b{re.escape(name)}\b", q.text)}


def check_tables(path: str, q: Query, schema: dict[str, set[str]]) -> list[Issue]:
    issues: list[Issue] = []
    tables = find_tables(q, schema)
    if not tables:
        issues.append(Issue(path, q.query_id, "ERROR", "NO_TABLE", "No known Defender XDR table referenced"))
        return issues
    # Check the first executable token and obvious union/join subquery table positions
    # without flagging capitalized column names that share a table prefix.
    code = [ln.strip() for ln in q.text.splitlines() if ln.strip() and not ln.strip().startswith("//")]
    candidates: set[str] = set()
    if code:
        m = re.match(r"^([A-Z][A-Za-z0-9_]+)\b", code[0])
        if m:
            candidates.add(m.group(1))
    for m in re.finditer(r"\b(?:union|join)\s+(?:kind=\w+\s+)?\(?\s*([A-Z][A-Za-z0-9_]+)\b", q.text):
        candidates.add(m.group(1))
    for tok in candidates:
        if tok not in schema and tok not in {"let", "union", "join"} and not re.match(r"^(where|project|summarize|extend|order|sort|distinct)$", tok):
            issues.append(Issue(path, q.query_id, "ERROR", "UNKNOWN_TABLE", f"Unknown table-like identifier: {tok}"))
    return issues


def check_classification(path: str, q: Query, schema: dict[str, set[str]]) -> list[Issue]:
    issues: list[Issue] = []
    tables = find_tables(q, schema)
    if q.classification == "CustomDetection-Ready":
        if len(tables) > 1:
            issues.append(Issue(path, q.query_id, "ERROR", "CD_MULTI_TABLE", f"CustomDetection-Ready uses {len(tables)} tables: {', '.join(sorted(tables))}"))
        for op in ("join", "union", "externaldata", "evaluate"):
            if re.search(rf"\b{op}\b", q.text, re.I):
                issues.append(Issue(path, q.query_id, "ERROR", "CD_OP", f"CustomDetection-Ready cannot use {op}"))
        if not re.search(r"\b(Timestamp|ReportId|DeviceId|AccountObjectId|NetworkMessageId|AlertId)\b", q.text):
            issues.append(Issue(path, q.query_id, "WARN", "CD_ENTITY", "No stable entity column visible"))
    return issues


def discover_files(kql_dir: Path) -> list[Path]:
    return sorted(kql_dir.glob("[0-9][0-9]_*.kql"))


def main(argv: Iterable[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate XDR IR KQL runbook")
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--json", action="store_true", help="Emit JSON report")
    parser.add_argument("--quiet", action="store_true", help="Only print summary and errors")
    parser.add_argument("paths", nargs="*", help="Optional kql file paths to validate instead of the whole library")
    args = parser.parse_args(list(argv) if argv is not None else None)

    root = args.root.resolve()
    schema_path = root / "schema" / "xdr_tables.json"
    kql_dir = root / "kql"
    try:
        schema = load_schema(schema_path)
    except Exception as exc:
        print(f"schema load failed: {exc}", file=sys.stderr)
        return 2

    all_queries: list[Query] = []
    all_issues: list[Issue] = []
    seen_ids: dict[str, str] = {}
    if args.paths:
        kql_files = [Path(p).resolve() for p in args.paths]
    else:
        kql_files = discover_files(kql_dir)
    for path in kql_files:
        qs, issues = parse_file(path, schema)
        all_queries.extend(qs)
        all_issues.extend(issues)
        for q in qs:
            if q.query_id in seen_ids:
                issue = Issue(path.name, q.query_id, "ERROR", "DUP_ID", f"Duplicate query ID also in {seen_ids[q.query_id]}")
                q.issues.append(issue)
                all_issues.append(issue)
            else:
                seen_ids[q.query_id] = path.name

    errors = [i for i in all_issues if i.level == "ERROR"]
    warns = [i for i in all_issues if i.level == "WARN"]
    summary = {
        "files": len(kql_files),
        "queries": len(all_queries),
        "custom_detection_ready": sum(1 for q in all_queries if q.classification == "CustomDetection-Ready"),
        "hunting_only": sum(1 for q in all_queries if q.classification == "Hunting-Only"),
        "errors": len(errors),
        "warnings": len(warns),
        "by_tier": {str(t): sum(1 for q in all_queries if q.tier == t) for t in (1, 2, 3, 4)},
    }

    if args.json:
        print(json.dumps({
            "summary": summary,
            "issues": [i.__dict__ for i in all_issues],
        }, indent=2))
    else:
        for issue in all_issues:
            if args.quiet and issue.level != "ERROR":
                continue
            print(issue.render())
        print(
            f"files={summary['files']} queries={summary['queries']} "
            f"cd_ready={summary['custom_detection_ready']} hunting={summary['hunting_only']} "
            f"errors={summary['errors']} warnings={summary['warnings']}"
        )
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
