#!/usr/bin/env python3
"""
rls_policy_verifier.py — Zero-dependency PostgreSQL SQL static auditor verifying
that every persistent CREATE TABLE enforces ENABLE ROW LEVEL SECURITY,
FORCE ROW LEVEL SECURITY, and safe NULLIF(current_setting(..., true), '') tenant policies.

License: MIT (Sovereign Micro-Tools)
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

VERSION = "1.0.0"

IDENT_PART = r'(?:"[^"]+"|[A-Za-z_][A-Za-z0-9_$]*)'
TABLE_IDENT = rf"(?P<table>(?:{IDENT_PART}\s*\.\s*)?{IDENT_PART})"

CREATE_TABLE_RE = re.compile(
    rf"(?is)\bCREATE\s+(?:(?P<temp>TEMP|TEMPORARY|UNLOGGED)\s+)?TABLE\s+"
    rf"(?:IF\s+NOT\s+EXISTS\s+)?{TABLE_IDENT}\b"
)

ENABLE_RLS_RE = re.compile(
    rf"(?is)\bALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?{TABLE_IDENT}\s+"
    rf"ENABLE\s+ROW\s+LEVEL\s+SECURITY\b"
)

FORCE_RLS_RE = re.compile(
    rf"(?is)\bALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?{TABLE_IDENT}\s+"
    rf"FORCE\s+ROW\s+LEVEL\s+SECURITY\b"
)

CREATE_POLICY_RE = re.compile(
    rf"(?is)\bCREATE\s+POLICY\s+(?P<policy>{IDENT_PART})\s+ON\s+{TABLE_IDENT}\b(?P<body>[^;]*)"
)

IGNORE_DIRECTIVE_RE = re.compile(r"(?i)--\s*rls-verifier:\s*ignore-table\s+([A-Za-z0-9_.\"]+)")

CURRENT_SETTING_RE = re.compile(r"(?is)\bcurrent_setting\s*\((?P<args>[^)]*)\)")
SAFE_NULLIF_RE = re.compile(
    r"(?is)\bNULLIF\s*\(\s*current_setting\s*\(\s*'[^']+'\s*,\s*true\s*\)\s*,\s*''\s*\)"
)
ALWAYS_TRUE_RE = re.compile(r"(?is)\b(?:USING|WITH\s+CHECK)\s*\(\s*true\s*\)")


@dataclass
class Finding:
    rule_id: str
    severity: str
    table: str
    file: str
    line: int
    message: str


def normalize_table_name(raw: str) -> str:
    """Normalize schema-qualified and quoted identifiers to lowercase canonical form."""
    parts = [p.strip().strip('"').lower() for p in raw.split(".")]
    if len(parts) == 2 and parts[0] == "public":
        return parts[1]
    return ".".join(parts)


def strip_sql_comments_preserve_lines(sql: str) -> str:
    """Remove -- and /* ... */ SQL comments while preserving line numbers and string literals."""
    out: List[str] = []
    i = 0
    n = len(sql)
    in_single = False
    in_double = False

    while i < n:
        ch = sql[i]
        nxt = sql[i + 1] if i + 1 < n else ""

        if in_single:
            out.append(ch)
            if ch == "'" and nxt == "'":
                out.append(nxt)
                i += 2
                continue
            if ch == "'":
                in_single = False
            i += 1
            continue

        if in_double:
            out.append(ch)
            if ch == '"' and nxt == '"':
                out.append(nxt)
                i += 2
                continue
            if ch == '"':
                in_double = False
            i += 1
            continue

        if ch == "'":
            in_single = True
            out.append(ch)
            i += 1
            continue

        if ch == '"':
            in_double = True
            out.append(ch)
            i += 1
            continue

        # Line comment --
        if ch == "-" and nxt == "-":
            while i < n and sql[i] != "\n":
                out.append(" ")
                i += 1
            continue

        # Block comment /* ... */
        if ch == "/" and nxt == "*":
            out.append("  ")
            i += 2
            while i < n:
                if sql[i] == "*" and (i + 1 < n and sql[i + 1] == "/"):
                    out.append("  ")
                    i += 2
                    break
                out.append("\n" if sql[i] == "\n" else " ")
                i += 1
            continue

        out.append(ch)
        i += 1

    return "".join(out)


def audit_sql_sources(
    sources: Sequence[Tuple[str, str]],
    allowed_global_tables: Optional[Set[str]] = None,
) -> Tuple[List[Finding], Dict[str, Dict[str, object]]]:
    """
    Audit one or more (filename, sql_text) migration sources collectively.
    Tables created in an earlier migration file can be enabled/policied in a later file.
    """
    allow_set = {normalize_table_name(t) for t in (allowed_global_tables or set())}
    tables: Dict[str, Tuple[str, int]] = {}
    enabled: Set[str] = set()
    forced: Set[str] = set()
    policies: Dict[str, List[Tuple[str, int, str, str]]] = {}

    for fname, raw_sql in sources:
        # Collect inline ignore directives before stripping comments
        for m in IGNORE_DIRECTIVE_RE.finditer(raw_sql):
            allow_set.add(normalize_table_name(m.group(1)))

        clean_sql = strip_sql_comments_preserve_lines(raw_sql)

        for m in CREATE_TABLE_RE.finditer(clean_sql):
            temp_kw = (m.group("temp") or "").upper()
            if temp_kw in {"TEMP", "TEMPORARY"}:
                continue
            tname = normalize_table_name(m.group("table"))
            line = clean_sql.count("\n", 0, m.start()) + 1
            if tname not in tables:
                tables[tname] = (fname, line)

        for m in ENABLE_RLS_RE.finditer(clean_sql):
            enabled.add(normalize_table_name(m.group("table")))

        for m in FORCE_RLS_RE.finditer(clean_sql):
            forced.add(normalize_table_name(m.group("table")))

        for m in CREATE_POLICY_RE.finditer(clean_sql):
            tname = normalize_table_name(m.group("table"))
            pol_name = m.group("policy").strip('"')
            body = m.group("body")
            line = clean_sql.count("\n", 0, m.start()) + 1
            policies.setdefault(tname, []).append((fname, line, pol_name, body))

    findings: List[Finding] = []
    summary: Dict[str, Dict[str, object]] = {}

    for tname, (fname, line) in sorted(tables.items()):
        if tname in allow_set:
            summary[tname] = {"status": "IGNORED_GLOBAL", "file": fname, "line": line}
            continue

        has_enable = tname in enabled
        has_force = tname in forced
        t_policies = policies.get(tname, [])

        summary[tname] = {
            "status": "AUDITED",
            "file": fname,
            "line": line,
            "enable_rls": has_enable,
            "force_rls": has_force,
            "policy_count": len(t_policies),
        }

        if not has_enable:
            findings.append(
                Finding(
                    rule_id="RLS-001",
                    severity="ERROR",
                    table=tname,
                    file=fname,
                    line=line,
                    message=f"Table '{tname}' is missing 'ALTER TABLE {tname} ENABLE ROW LEVEL SECURITY;'",
                )
            )

        if not has_force:
            findings.append(
                Finding(
                    rule_id="RLS-002",
                    severity="ERROR",
                    table=tname,
                    file=fname,
                    line=line,
                    message=f"Table '{tname}' is missing 'ALTER TABLE {tname} FORCE ROW LEVEL SECURITY;' (table owner bypasses RLS without FORCE)",
                )
            )

        if not t_policies:
            findings.append(
                Finding(
                    rule_id="RLS-003",
                    severity="ERROR",
                    table=tname,
                    file=fname,
                    line=line,
                    message=f"Table '{tname}' has 0 CREATE POLICY definitions",
                )
            )
            continue

        for p_file, p_line, p_name, p_body in t_policies:
            if ALWAYS_TRUE_RE.search(p_body):
                findings.append(
                    Finding(
                        rule_id="RLS-006",
                        severity="ERROR",
                        table=tname,
                        file=p_file,
                        line=p_line,
                        message=f"Policy '{p_name}' on '{tname}' contains permissive 'USING (true)' / 'WITH CHECK (true)' bypass",
                    )
                )

            cs_matches = list(CURRENT_SETTING_RE.finditer(p_body))
            if cs_matches:
                safe_matches = list(SAFE_NULLIF_RE.finditer(p_body))
                if len(safe_matches) < len(cs_matches):
                    findings.append(
                        Finding(
                            rule_id="RLS-004",
                            severity="ERROR",
                            table=tname,
                            file=p_file,
                            line=p_line,
                            message=(
                                f"Policy '{p_name}' on '{tname}' calls current_setting() without "
                                "fail-closed NULLIF(current_setting('...', true), '') guard"
                            ),
                        )
                    )

            is_select_only = bool(re.search(r"(?i)\bFOR\s+SELECT\b", p_body))
            has_using = bool(re.search(r"(?i)\bUSING\s*\(", p_body))
            has_with_check = bool(re.search(r"(?i)\bWITH\s+CHECK\s*\(", p_body))
            if has_using and not has_with_check and not is_select_only:
                findings.append(
                    Finding(
                        rule_id="RLS-005",
                        severity="WARNING",
                        table=tname,
                        file=p_file,
                        line=p_line,
                        message=f"Policy '{p_name}' on '{tname}' defines USING(...) without WITH CHECK(...) on non-SELECT policy",
                    )
                )

    return findings, summary


def iter_sql_files(paths: Sequence[str]) -> Iterable[Path]:
    for raw in paths:
        p = Path(raw)
        if p.is_file():
            yield p
        elif p.is_dir():
            for root, dirs, files in os.walk(p):
                dirs[:] = [
                    d
                    for d in dirs
                    if d not in {".git", "node_modules", "__pycache__", ".venv", "venv"}
                ]
                for fname in sorted(files):
                    if fname.lower().endswith(".sql"):
                        yield Path(root) / fname


def run_self_test() -> int:
    """Run deterministic self-tests verifying all RLS audit rules and edge cases."""
    # 1. Valid strict FORCE RLS migration
    valid_sql = """
    CREATE TABLE public.tenant_invoices (
        id UUID PRIMARY KEY,
        tenant_id UUID NOT NULL,
        amount_cents INT NOT NULL
    );
    ALTER TABLE "public"."tenant_invoices" ENABLE ROW LEVEL SECURITY;
    ALTER TABLE tenant_invoices FORCE ROW LEVEL SECURITY;
    CREATE POLICY inv_tenant_iso ON tenant_invoices
        USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
        WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);
    """
    f1, _ = audit_sql_sources([("001_valid.sql", valid_sql)])
    assert f1 == [], f"Expected 0 findings on valid SQL, got {f1}"

    # 2. Missing FORCE RLS + commented-out fake FORCE RLS trap
    missing_force_sql = """
    CREATE TABLE tenant_leads (id UUID PRIMARY KEY, tenant_id UUID NOT NULL);
    ALTER TABLE tenant_leads ENABLE ROW LEVEL SECURITY;
    -- ALTER TABLE tenant_leads FORCE ROW LEVEL SECURITY;
    /* ALTER TABLE tenant_leads FORCE ROW LEVEL SECURITY; */
    CREATE POLICY leads_iso ON tenant_leads
        USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
        WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);
    """
    f2, _ = audit_sql_sources([("002_no_force.sql", missing_force_sql)])
    ids2 = {f.rule_id for f in f2}
    assert ids2 == {"RLS-002"}, f"Expected only RLS-002, got {ids2}"

    # 3. Unsafe current_setting without NULLIF + missing WITH CHECK
    unsafe_cs_sql = """
    CREATE TABLE api_keys (id UUID PRIMARY KEY, tenant_id UUID NOT NULL);
    ALTER TABLE api_keys ENABLE ROW LEVEL SECURITY;
    ALTER TABLE api_keys FORCE ROW LEVEL SECURITY;
    CREATE POLICY keys_iso ON api_keys
        USING (tenant_id = current_setting('app.current_tenant_id')::uuid);
    """
    f3, _ = audit_sql_sources([("003_unsafe_cs.sql", unsafe_cs_sql)])
    ids3 = {f.rule_id for f in f3}
    assert "RLS-004" in ids3 and "RLS-005" in ids3, f"Expected RLS-004 & RLS-005, got {ids3}"

    # 4. Permissive USING (true) bypass
    bypass_sql = """
    CREATE TABLE audit_logs (id UUID PRIMARY KEY, tenant_id UUID NOT NULL);
    ALTER TABLE audit_logs ENABLE ROW LEVEL SECURITY;
    ALTER TABLE audit_logs FORCE ROW LEVEL SECURITY;
    CREATE POLICY open_all ON audit_logs FOR SELECT USING (true);
    """
    f4, _ = audit_sql_sources([("004_bypass.sql", bypass_sql)])
    ids4 = {f.rule_id for f in f4}
    assert "RLS-006" in ids4, f"Expected RLS-006, got {ids4}"

    # 5. Missing ENABLE, FORCE, and POLICY completely
    naked_sql = "CREATE TABLE IF NOT EXISTS billing_accounts (id UUID PRIMARY KEY);"
    f5, _ = audit_sql_sources([("005_naked.sql", naked_sql)])
    ids5 = {f.rule_id for f in f5}
    assert ids5 == {"RLS-001", "RLS-002", "RLS-003"}, f"Expected RLS-001/002/003, got {ids5}"

    # 6. Inline ignore-table directive + temp table skip
    ignore_sql = """
    -- rls-verifier: ignore-table schema_migrations
    CREATE TABLE schema_migrations (version TEXT PRIMARY KEY);
    CREATE TEMP TABLE scratch_import (raw TEXT);
    """
    f6, _ = audit_sql_sources([("006_ignore.sql", ignore_sql)])
    assert f6 == [], f"Expected 0 findings for ignored/temp tables, got {f6}"

    print("PASS: rls_policy_verifier.py self-test (6/6 test suites verified, 0 errors).")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="rls-policy-verifier",
        description="Zero-dependency PostgreSQL SQL static auditor for ENABLE/FORCE ROW LEVEL SECURITY and NULLIF(current_setting()) tenant policies.",
    )
    parser.add_argument("paths", nargs="*", help="SQL files or migration directories to audit")
    parser.add_argument(
        "--allow-global-table",
        action="append",
        default=[],
        help="Table name exempted from tenant RLS (may be repeated)",
    )
    parser.add_argument(
        "--fail-on-warn",
        action="store_true",
        help="Exit non-zero on WARNING findings (e.g., RLS-005) as well as ERROR findings",
    )
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON report")
    parser.add_argument("--self-test", action="store_true", help="Run built-in verification suite")
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.self_test:
        return run_self_test()

    if not args.paths:
        parser.print_help()
        return 2

    sources: List[Tuple[str, str]] = []
    for sql_path in iter_sql_files(args.paths):
        sources.append((str(sql_path), sql_path.read_text(encoding="utf-8", errors="replace")))

    if not sources:
        print("No .sql files found in target path(s).", file=sys.stderr)
        return 2

    findings, summary = audit_sql_sources(sources, set(args.allow_global_tables if hasattr(args, "allow_global_tables") else args.allow_global_table))
    errors = [f for f in findings if f.severity == "ERROR"]
    warnings = [f for f in findings if f.severity == "WARNING"]

    if args.as_json:
        report = {
            "tool": "rls-policy-verifier",
            "version": VERSION,
            "files_audited": len(sources),
            "tables_audited": len(summary),
            "error_count": len(errors),
            "warning_count": len(warnings),
            "tables": summary,
            "findings": [asdict(f) for f in findings],
        }
        print(json.dumps(report, indent=2))
    else:
        for f in findings:
            print(f"[{f.severity}] {f.rule_id} {f.file}:{f.line} (table: {f.table}) — {f.message}")
        print(
            f"\nAudited {len(sources)} SQL file(s), {len(summary)} table(s): "
            f"{len(errors)} error(s), {len(warnings)} warning(s)."
        )

    if errors or (args.fail_on_warn and warnings):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
