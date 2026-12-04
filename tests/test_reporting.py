import json

from audit_workbench.engine import run_manual_review
from audit_workbench.models import AssessmentPack
from audit_workbench.reporting import export_assessment


def test_reports_retain_and_escape_assessor_notes(tmp_path) -> None:
    pack = AssessmentPack.model_validate(
        {
            "id": "test-pack",
            "title": "Test assessment",
            "version": "1",
            "description": "Test.",
            "controls": [
                {
                    "id": "mfa",
                    "title": "MFA <script>",
                    "requirement": "MFA is enforced.",
                    "question": "Is MFA enforced?",
                    "evidence_guidance": "Review the policy.",
                }
            ],
        }
    )
    answers = iter(["1", "<script>alert(1)</script>"])
    assessment = run_manual_review(
        pack,
        {},
        "interview",
        input_fn=lambda _prompt: next(answers),
        output_fn=lambda _message: None,
    )

    json_path, html_path = export_assessment(assessment, tmp_path)
    html = html_path.read_text(encoding="utf-8")

    assert json_path.is_file()
    report = json.loads(json_path.read_text(encoding="utf-8"))
    assert report["controls"][0]["observations"][0]["assessor_notes"] == (
        "<script>alert(1)</script>"
    )
    assert "<strong>Interview:</strong>" in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "<script>alert(1)</script>" not in html
