#!/usr/bin/env python3
"""Add the routing fields to an (enriched) scan report, ready for the store POST.

    python3 tools/store-payload.py --report enriched.json \
        --scan-id S --client-id C --client-name N --target D --consensus-status success \
        -o payload.json

This was an inline `jq` expression in the store job. It moved here so the step
can be tested, and so the one rule that matters about its transport is written
down where it cannot be lost: **the report arrives as a file path, never as an
argument or an environment variable.** A report or an analysis is routinely
hundreds of kilobytes; Linux caps a single argument or environment string at
about 128KB, and past that the runner cannot even start the step ("Argument list
too long"). Only the small routing scalars are passed on the command line.

The shape is exactly what the jq produced: the report as-is, minus
`tools_used`, with the routing fields added alongside — and, as with jq's `+`,
overriding any report field of the same name. The dashboard renders straight
off this document.

Exit codes: 0 written, 2 a usage problem (missing, unreadable or non-object report).
"""

from __future__ import annotations

import argparse
import datetime
import json
import pathlib
import sys
from typing import Any

PRODUCT_ID = "dnsguard"


def store_payload(
    report: dict[str, Any],
    *,
    scan_id: str,
    client_id: str,
    client_name: str,
    target: str,
    consensus_status: str,
    timestamp: str,
) -> dict[str, Any]:
    """`del(.tools_used) + {routing fields}`, the jq it replaces."""
    payload = {k: v for k, v in report.items() if k != "tools_used"}
    payload.update(
        {
            "product_id": PRODUCT_ID,
            "scan_id": scan_id,
            "client_id": client_id,
            "client_name": client_name,
            "target": target,
            "status": "completed",
            "consensus": {"status": consensus_status},
            "timestamp": timestamp,
        }
    )
    return payload


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="dnsguard-store-payload")
    parser.add_argument("--report", required=True, help="path to the report to store")
    parser.add_argument("--scan-id", required=True)
    parser.add_argument("--client-id", required=True)
    parser.add_argument("--client-name", required=True)
    parser.add_argument("--target", required=True)
    parser.add_argument(
        "--consensus-status", default="", help="the AI analysis job's result, e.g. success"
    )
    parser.add_argument("-o", "--output", required=True, help="where to write the payload")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    report_path = pathlib.Path(args.report)
    if not report_path.is_file():
        print(f"no such report: {report_path}", file=sys.stderr)
        return 2
    try:
        report = json.loads(report_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        print(f"{report_path} is not valid JSON: {exc}", file=sys.stderr)
        return 2
    if not isinstance(report, dict):
        print(f"{report_path} is not a JSON object", file=sys.stderr)
        return 2

    payload = store_payload(
        report,
        scan_id=args.scan_id,
        client_id=args.client_id,
        client_name=args.client_name,
        target=args.target,
        consensus_status=args.consensus_status,
        timestamp=datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    )
    pathlib.Path(args.output).write_text(
        json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    print(f"payload written for scan_id={args.scan_id} ({len(payload)} top-level fields)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
