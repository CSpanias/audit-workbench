import pytest

from audit_workbench.models import AssessmentPack


@pytest.fixture
def minimal_pack() -> AssessmentPack:
    return AssessmentPack.model_validate(
        {
            "id": "test-pack",
            "title": "Test assessment",
            "version": "1",
            "description": "Test.",
            "context": [
                {
                    "id": "gateway",
                    "label": "Gateway",
                    "options": ["A", "B"],
                }
            ],
            "controls": [
                {
                    "id": "mfa",
                    "title": "MFA",
                    "requirement": "MFA is enforced.",
                    "question": "Is MFA enforced?",
                    "evidence_guidance": "Review the policy.",
                    "applies_when": {"gateway": ["A"]},
                }
            ],
        }
    )
