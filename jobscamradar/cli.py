"""Command-line interface: python -m jobscamradar [FILE] [--text TEXT] [--json]"""
from __future__ import annotations

import argparse
import json
import sys

from .engine import analyze


def format_report(report) -> str:
    lines = [f"Scam risk score: {report.score}/100",
             f"Verdict: {report.verdict}", ""]
    if report.findings:
        lines.append("Warning signs found:")
        for f in report.findings:
            lines.append(f"  [+{f.points:>2}] {f.reason}")
            lines.append(f"        evidence: \"{f.evidence}\"")
            if f.advice:
                lines.append(f"        -> {f.advice}")
    else:
        lines.append("Warning signs found: none")
    if report.positives:
        lines.append("")
        lines.append("Trust signals:")
        for f in report.positives:
            lines.append(f"  [{f.points:>3}] {f.reason} (\"{f.evidence}\")")
    lines.append("")
    lines.append("Rule-based estimate only - always verify the employer independently.")
    return "\n".join(lines)


def main(argv=None) -> int:
    p = argparse.ArgumentParser(
        prog="jobscamradar",
        description="Score an Indian job listing / WhatsApp recruiter message for scam risk (offline).")
    p.add_argument("file", nargs="?", help="text file with the listing (default: read stdin)")
    p.add_argument("--text", help="listing text passed directly")
    p.add_argument("--json", action="store_true", help="output JSON instead of text")
    args = p.parse_args(argv)

    if args.text:
        text = args.text
    elif args.file:
        with open(args.file, encoding="utf-8") as fh:
            text = fh.read()
    else:
        text = sys.stdin.read()
    try:
        report = analyze(text)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(report.to_dict(), indent=2, ensure_ascii=False)
          if args.json else format_report(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
