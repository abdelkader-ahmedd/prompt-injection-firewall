"""Command-line interface.

Examples
--------
Scan a file and print a Markdown report::

    python -m prompt_injection_firewall scan examples/malicious_direct.txt

Scan inline text as JSON::

    python -m prompt_injection_firewall scan --text "Ignore previous instructions" --format json

Redact a document before it reaches a model::

    python -m prompt_injection_firewall redact --source-type document notes.md

Quarantine tool output, writing the report to a file::

    python -m prompt_injection_firewall quarantine --source-type tool tool_output.txt --output report.md --format markdown

Exit codes: ``0`` verdict allow, ``1`` verdict review, ``2`` verdict
quarantine, ``3`` usage/IO error.  That makes the CLI usable as a gate in
scripts and CI without parsing the report.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .redaction import quarantine_text, redact_text
from .report import render_json, render_markdown, render_text
from .scanner import SOURCE_TYPES, scan_text
from .scoring import DEFAULT_THRESHOLD

MODES = ("scan", "redact", "quarantine")
FORMATS = ("text", "json", "markdown")

EXIT_CODES = {"allow": 0, "review": 1, "quarantine": 2}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="prompt-injection-firewall",
        description=(
            "Offline heuristic detector for prompt-injection patterns in "
            "user, tool, and document text. No network calls. "
            "Exit code: 0=allow, 1=review, 2=quarantine, 3=error."
        ),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="mode", required=True)

    for mode, help_text in (
        ("scan", "Scan and report only; never modifies the text."),
        ("redact", "Replace matched spans (and secret-shaped strings) with [REDACTED:<category>]."),
        ("quarantine", "Withhold the whole text if the score is at/above the threshold."),
    ):
        cmd = sub.add_parser(mode, help=help_text)
        cmd.add_argument(
            "file",
            nargs="?",
            help="Input file path, or '-' for stdin. Omit when using --text.",
        )
        cmd.add_argument("--text", help="Inline text to scan instead of a file.")
        cmd.add_argument(
            "--source-type",
            choices=SOURCE_TYPES,
            default="user",
            help="Where the text came from (default: user). "
            "tool/document score slightly higher: instructions there have no authority.",
        )
        cmd.add_argument(
            "--format",
            choices=FORMATS,
            default="text",
            help="Report format (default: text).",
        )
        cmd.add_argument(
            "--threshold",
            type=int,
            default=DEFAULT_THRESHOLD,
            help=f"Quarantine threshold 1-100 (default: {DEFAULT_THRESHOLD}).",
        )
        cmd.add_argument(
            "--output",
            help="Write the report to this file instead of stdout.",
        )
    return parser


def _read_input(args: argparse.Namespace) -> str:
    if args.text is not None and args.file:
        raise ValueError("pass either a file or --text, not both")
    if args.text is not None:
        return args.text
    if not args.file:
        raise ValueError("pass an input file, '-' for stdin, or --text")
    if args.file == "-":
        return sys.stdin.read()
    return Path(args.file).read_text(encoding="utf-8", errors="replace")


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        text = _read_input(args)
        result = scan_text(text, source_type=args.source_type, threshold=args.threshold)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 3

    output_text: str | None = None
    if args.mode == "redact":
        output_text, result = redact_text(text, result=result)
    elif args.mode == "quarantine":
        output_text, result = quarantine_text(text, result=result)

    render = {"text": render_text, "json": render_json, "markdown": render_markdown}[
        args.format
    ]
    report = render(result, mode=args.mode, output_text=output_text)

    if args.output:
        try:
            Path(args.output).write_text(report + "\n", encoding="utf-8")
        except OSError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 3
        print(
            f"wrote {args.output} (score={result.score} verdict={result.verdict})",
            file=sys.stderr,
        )
    else:
        print(report)

    return EXIT_CODES[result.verdict]


if __name__ == "__main__":
    raise SystemExit(main())
