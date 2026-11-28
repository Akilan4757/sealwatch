"""Safe terminal, Markdown, HTML, and JSON renderers for stored scan findings."""

from __future__ import annotations

import html
from typing import Any

from sealwatch.canon import b64_to_path, canonical_json, display_path, display_text

LIMITS = (
    "SealWatch is tamper-evident, not tamper-proof. It detects changes after scans; "
    "it does not prevent attacks. Results depend on the host kernel and a clean baseline. "
    "Risk tags are heuristics. Local claimed timestamps are not trusted time."
)


def _path(finding: dict[str, Any]) -> str:
    return display_path(b64_to_path(finding["path_b64"]))


def render_terminal(document: dict[str, Any]) -> str:
    lines = ["SealWatch scan report", "===================="]
    for finding in document.get("findings", []):
        line = f"{display_text(str(finding['kind']).capitalize())}: {_path(finding)}"
        tags = finding.get("tags", [])
        if tags:
            safe_tags = display_text(", ".join(str(tag) for tag in tags))
            line += f" [{display_text(str(finding.get('severity', 'low')))}; heuristic: {safe_tags}]"
        lines.append(line)
        for reason in finding.get("risk_explanations", []):
            lines.append(f"  Heuristic reason: {display_text(str(reason))}")
    ignored = document.get("ignored", {})
    rules = canonical_json(ignored.get("rules", [])).decode("ascii")
    lines.append(f"Ignored paths: {ignored.get('count', 0)}; rules: {display_text(rules)}")
    lines.append(f"Unverified paths: {len(document.get('unverified', []))}")
    for item in document.get("unverified", []):
        path = display_path(b64_to_path(item["path_b64"]))
        lines.append(f"  Could not verify: {path} ({display_text(item.get('reason', 'unknown error'))})")
    lines.append(f"Unstable paths: {len(document.get('unstable', []))}")
    for item in document.get("unstable", []):
        lines.append(f"  Unstable: {display_path(b64_to_path(item['path_b64']))}")
    lines.extend(["", "Limits", LIMITS])
    return "\n".join(lines) + "\n"


def render_markdown(document: dict[str, Any]) -> str:
    lines = ["# SealWatch scan report", "", "## Findings", ""]
    findings = document.get("findings", [])
    if not findings:
        lines.append("No changes detected.")
    for finding in findings:
        path = _path(finding).replace("`", "\\`").replace("<", "&lt;").replace(">", "&gt;")
        tags = finding.get("tags", [])
        safe_tags = display_text(", ".join(str(tag) for tag in tags)).replace("<", "&lt;").replace(">", "&gt;")
        severity = display_text(str(finding.get("severity", "low"))).replace("<", "&lt;").replace(">", "&gt;")
        suffix = f" — {severity} heuristic ({safe_tags})" if tags else ""
        kind = display_text(str(finding.get("kind", ""))).replace("<", "&lt;").replace(">", "&gt;")
        lines.append(f"- **{kind}** `{path}`{suffix}")
        for reason in finding.get("risk_explanations", []):
            safe_reason = display_text(str(reason)).replace("<", "&lt;").replace(">", "&gt;")
            lines.append(f"  - Heuristic reason: {safe_reason}")
    ignored = document.get("ignored", {})
    lines.extend(
        [
            "",
            "## Scan coverage",
            "",
            f"- Ignored paths: {ignored.get('count', 0)}",
            f"- Ignore rules: `{canonical_json(ignored.get('rules', [])).decode('ascii')}`",
            f"- Unverified paths: {len(document.get('unverified', []))}",
            f"- Unstable paths: {len(document.get('unstable', []))}",
            "",
            "### Unverified details",
            "",
            *[
                f"- `{display_path(b64_to_path(item['path_b64'])).replace('<', '&lt;').replace('>', '&gt;')}` "
                f"— {display_text(item.get('reason', 'unknown error')).replace('<', '&lt;').replace('>', '&gt;')}"
                for item in document.get("unverified", [])
            ],
            "",
            "### Unstable details",
            "",
            *[
                f"- `{display_path(b64_to_path(item['path_b64']))}`"
                for item in document.get("unstable", [])
            ],
            "",
            "## Limits",
            "",
            LIMITS,
            "",
        ]
    )
    return "\n".join(lines)


def render_html(document: dict[str, Any]) -> str:
    rows = []
    for finding in document.get("findings", []):
        path = html.escape(_path(finding), quote=True)
        kind = html.escape(str(finding.get("kind", "")), quote=True)
        severity = html.escape(str(finding.get("severity", "low")), quote=True)
        tags = html.escape(", ".join(finding.get("tags", [])), quote=True)
        reasons = html.escape("; ".join(finding.get("risk_explanations", [])), quote=True)
        rows.append(
            f"<tr><td>{kind}</td><td><code>{path}</code></td>"
            f"<td>{severity}</td><td>{tags}<br>{reasons}</td></tr>"
        )
    if not rows:
        rows.append('<tr><td colspan="4">No changes detected.</td></tr>')
    ignored = document.get("ignored", {})
    rules = html.escape(canonical_json(ignored.get("rules", [])).decode("ascii"), quote=True)
    limits = html.escape(LIMITS, quote=True)
    unverified_rows = "".join(
        f"<li><code>{html.escape(display_path(b64_to_path(item['path_b64'])), quote=True)}</code>: "
        f"{html.escape(str(item.get('reason', 'unknown error')), quote=True)}</li>"
        for item in document.get("unverified", [])
    )
    unstable_rows = "".join(
        f"<li><code>{html.escape(display_path(b64_to_path(item['path_b64'])), quote=True)}</code></li>"
        for item in document.get("unstable", [])
    )
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>SealWatch scan report</title><style>
body{{font:16px/1.5 system-ui,sans-serif;max-width:960px;margin:2rem auto;padding:0 1rem;color:#17202a}}
table{{border-collapse:collapse;width:100%}}th,td{{border:1px solid #aaa;padding:.5rem;text-align:left}}
code{{overflow-wrap:anywhere}}.limits{{border-left:4px solid #b36b00;padding:.75rem}}
@media(prefers-color-scheme:dark){{body{{background:#111;color:#eee}}th,td{{border-color:#555}}}}
@media print{{body{{max-width:none}}}}
</style></head><body><h1>SealWatch scan report</h1><h2>Findings</h2>
<table><thead><tr><th>Kind</th><th>Path</th><th>Severity</th><th>Heuristic tags</th></tr></thead>
<tbody>{''.join(rows)}</tbody></table><h2>Coverage</h2>
<p>Ignored paths: {int(ignored.get('count', 0))}; rules: <code>{rules}</code></p>
<p>Unverified: {len(document.get('unverified', []))}; unstable: {len(document.get('unstable', []))}</p>
<h3>Unverified details</h3><ul>{unverified_rows}</ul>
<h3>Unstable details</h3><ul>{unstable_rows}</ul>
<h2>Limits</h2><p class="limits">{limits}</p></body></html>"""


def render_json(document: dict[str, Any]) -> str:
    return canonical_json(document).decode("ascii")
