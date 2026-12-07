"""CLI for FSI Open Banking JWT & FAPI 2.0 Auditor."""

import argparse
import json
from pathlib import Path
import sys
from typing import List, Optional

from fapi_auditor.jwt_checks import FapiFinding, audit_jwt_payload
from fapi_auditor.oauth_checks import audit_oauth_metadata


def format_markdown(findings: List[FapiFinding]) -> str:
    if not findings:
        return "# FAPI 2.0 Audit Report\n\nAll Open Banking JWT and OAuth2 checks passed.\n"
    lines = [
        "# FAPI 2.0 Audit Report",
        "",
        "| Severity | Rule ID | Issue | Spec Reference |",
        "|---|---|---|---|",
    ]
    for f in findings:
        lines.append(f"| {f.severity.upper()} | `{f.rule_id}` | {f.message} | {f.spec_ref} |")
    return "\n".join(lines) + "\n"


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="fapi-audit", description="Audit Open Banking JWT/OAuth2 configs against FAPI 2.0.")
    parser.add_argument("config_file", type=Path, help="Path to JSON bundle with header, claims, and oauth_metadata.")
    parser.add_argument("--format", choices=["json", "markdown"], default="markdown")
    args = parser.parse_args(argv)

    bundle = json.loads(args.config_file.read_text(encoding="utf-8"))
    findings: List[FapiFinding] = []
    if "header" in bundle and "claims" in bundle:
        findings.extend(audit_jwt_payload(bundle["header"], bundle["claims"]))
    if "oauth_metadata" in bundle:
        findings.extend(audit_oauth_metadata(bundle["oauth_metadata"]))

    if args.format == "json":
        print(json.dumps([f.to_dict() for f in findings], indent=2))
    else:
        print(format_markdown(findings))

    return 1 if any(f.severity in {"critical", "high"} for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
