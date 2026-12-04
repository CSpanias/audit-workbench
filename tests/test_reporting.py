from audit_workbench.engine import run_manual_review
from audit_workbench.models import AssessmentPack
from audit_workbench.reporting import export_assessment


def test_html_report_escapes_assessor_evidence(tmp_path) -> None:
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
    answers = iter(["1", "<script>alert(1)</script>", "", ""])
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
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "<script>alert(1)</script>" not in html
