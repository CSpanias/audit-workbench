"""Export an assessment and its evidence as JSON and self-contained HTML."""

from html import escape
from pathlib import Path

from audit_workbench.models import Assessment


def export_assessment(
    assessment: Assessment,
    output_dir: str | Path,
) -> tuple[Path, Path]:
    destination = Path(output_dir)
    destination.mkdir(parents=True, exist_ok=True)
    json_path = destination / f"{assessment.pack_id}-results.json"
    html_path = destination / f"{assessment.pack_id}-report.html"

    json_path.write_text(
        assessment.model_dump_json(indent=2) + "\n",
        encoding="utf-8",
    )
    html_path.write_text(_render_html(assessment), encoding="utf-8")
    return json_path, html_path


def _render_html(assessment: Assessment) -> str:
    rows = []
    for control in assessment.controls:
        scope_html = (
            "<p class=\"scope\">Scope: "
            + escape(", ".join(f"{key}={value}" for key, value in control.scope.items()))
            + "</p>"
            if control.scope
            else ""
        )
        evidence_items = []
        for observation in control.observations:
            if not observation.evidence and observation.method in ("interview", "ui_review"):
                evidence_items.append(
                    f"<li><strong>{escape(observation.method.replace('_', ' ').title())}:</strong> "
                    "No separate evidence recorded.</li>"
                )
            for evidence in observation.evidence:
                reference = (
                    f" <span class=\"reference\">({escape(evidence.source_reference)})</span>"
                    if evidence.source_reference
                    else ""
                )
                evidence_items.append(
                    f"<li><strong>{escape(observation.method.replace('_', ' ').title())}:</strong> "
                    f"{escape(evidence.statement)}{reference}</li>"
                )
            if observation.assessor_notes:
                evidence_items.append(
                    f"<li><strong>Assessor notes:</strong> "
                    f"{escape(observation.assessor_notes)}</li>"
                )
        evidence_html = (
            f"<ul>{''.join(evidence_items)}</ul>" if evidence_items else "<p>Not recorded.</p>"
        )
        rows.append(
            "<tr>"
            f"<th scope=\"row\">{escape(control.title)}{scope_html}</th>"
            f"<td>{escape(control.effective_status.replace('_', ' ').title())}</td>"
            f"<td>{escape(control.requirement)}</td>"
            f"<td>{evidence_html}</td>"
            "</tr>"
        )

    context_rows = "".join(
        f"<tr><th scope=\"row\">{escape(key.replace('_', ' ').title())}</th>"
        f"<td>{escape(', '.join(value) if isinstance(value, list) else value)}</td></tr>"
        for key, value in assessment.context.items()
    )
    collection_notes_html = (
        "<h2>Collection notes</h2><ul>"
        + "".join(f"<li>{escape(note)}</li>" for note in assessment.collection_notes)
        + "</ul>"
        if assessment.collection_notes
        else ""
    )
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{escape(assessment.pack_title)} - Assessment</title>
  <style>
    body {{ color: #17212b; font: 16px/1.5 system-ui, sans-serif; margin: 2rem auto; max-width: 1200px; padding: 0 1rem; }}
    table {{ border-collapse: collapse; margin: 1rem 0 2rem; width: 100%; }}
    th, td {{ border: 1px solid #c8d0d8; padding: .65rem; text-align: left; vertical-align: top; }}
    thead th {{ background: #edf2f7; }}
    tbody th {{ min-width: 12rem; }}
    .meta {{ color: #475569; }}
    .reference {{ color: #475569; overflow-wrap: anywhere; }}
  </style>
</head>
<body>
  <h1>{escape(assessment.pack_title)}</h1>
  <p class="meta">Pack version {escape(assessment.pack_version)} ·
    Assessment {escape(assessment.id)} · {escape(assessment.started_at.isoformat())}</p>
  <h2>Assessment context</h2>
  <table><tbody>{context_rows or '<tr><td>No context recorded.</td></tr>'}</tbody></table>
  {collection_notes_html}
  <h2>Control results</h2>
  <table>
    <thead><tr><th>Control</th><th>Status</th><th>Requirement</th><th>Evidence and notes</th></tr></thead>
    <tbody>{''.join(rows)}</tbody>
  </table>
</body>
</html>
"""
