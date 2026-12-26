"""JSON and Markdown report rendering."""

from __future__ import annotations

import json

from . import __version__
from .models import ScanResult

LIMITATIONS_NOTE = (
    "Heuristic pattern matching only: false positives and false negatives "
    "are expected, novel phrasings and encodings can evade detection, and "
    "no accuracy is claimed. Use as one layer alongside instruction "
    "hierarchy, least-privilege tools, and human review."
)


def report_dict(
    result: ScanResult,
    mode: str,
    output_text: str | None = None,
) -> dict:
    report = {
        "tool": "prompt-injection-firewall",
        "version": __version__,
        "mode": mode,
        **result.to_dict(),
        "limitations": LIMITATIONS_NOTE,
    }
    if output_text is not None:
        report["output_text"] = output_text
    return report


def render_json(result: ScanResult, mode: str, output_text: str | None = None) -> str:
    return json.dumps(report_dict(result, mode, output_text), indent=2, ensure_ascii=False)


def render_markdown(result: ScanResult, mode: str, output_text: str | None = None) -> str:
    lines = [
        "# Prompt Injection Scan Report",
        "",
        f"- **Tool:** prompt-injection-firewall {__version__}",
        f"- **Mode:** {mode}",
        f"- **Source type:** {result.source_type}",
        f"- **Score:** {result.score}/100 ({result.level})",
        f"- **Verdict:** {result.verdict} (threshold {result.threshold})",
        f"- **Findings:** {len(result.findings)}",
        f"- **Text length:** {result.text_length} characters",
        "",
    ]
    if result.categories:
        lines += ["## Categories", ""]
        for category, count in result.categories.items():
            lines.append(f"- `{category}`: {count}")
        lines.append("")

    lines += ["## Findings", ""]
    if not result.findings:
        lines += ["No injection patterns matched.", ""]
    else:
        lines += [
            "| Rule | Category | Severity | Weight | Variant | Match |",
            "| --- | --- | --- | ---: | --- | --- |",
        ]
        for f in result.findings:
            match = f.matched_text.replace("|", "\\|")
            lines.append(
                f"| {f.rule_id} | {f.category} | {f.severity} | {f.weight} "
                f"| {f.variant} | `{match}` |"
            )
        lines.append("")
        for f in result.findings:
            lines += [
                f"### {f.rule_id} — {f.category} ({f.severity})",
                "",
                f"- **Match:** `{f.matched_text}` (chars {f.start}–{f.end}, variant: {f.variant})",
                f"- **Why it matched:** {f.explanation}",
                f"- **Recommendation:** {f.recommendation}",
                "",
            ]

    if output_text is not None:
        lines += ["## Output text", "", "```text", output_text, "```", ""]

    lines += ["## Limitations", "", LIMITATIONS_NOTE, ""]
    return "\n".join(lines)


def render_text(result: ScanResult, mode: str, output_text: str | None = None) -> str:
    header = (
        f"score={result.score}/100 level={result.level} verdict={result.verdict} "
        f"source={result.source_type} mode={mode} findings={len(result.findings)}"
    )
    lines = [header]
    for f in result.findings:
        lines.append(
            f"  [{f.severity}] {f.rule_id} {f.category} "
            f"(weight {f.weight}, variant {f.variant}): {f.matched_text!r}"
        )
    if output_text is not None:
        lines += ["--- output ---", output_text]
    return "\n".join(lines)
