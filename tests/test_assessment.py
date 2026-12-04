import pytest

from audit_workbench.engine import (
    build_assessment,
    collect_context,
    run_manual_review,
)
from audit_workbench.models import (
    AssessmentPack,
    ContextField,
    Evidence,
    Observation,
)
from audit_workbench.packs import load_builtin_pack


def test_barracuda_pack_loads_with_gateway_identification_context() -> None:
    pack = load_builtin_pack("barracuda-remote-access")

    assert pack.context[1].id == "gateway_model"
    assert any(control.id == "tunnel-protection" for control in pack.controls)


def test_firewall_pack_matches_parser_finding_ids() -> None:
    pack = load_builtin_pack("firewall-configuration")

    assert {
        "broad-allow-rule",
        "admin-services-on-wan",
        "admin-service-vip-policy",
        "legacy-service-policy",
        "logging-coverage-gap",
        "policy-logging-gap",
        "local-admin-auth",
        "ntp-server-review",
        "temporary-access-review",
    }.issubset({control.id for control in pack.controls})


@pytest.mark.parametrize(
    ("answer", "status"),
    [
        ("1", "compliant"),
        ("2", "non_compliant"),
        ("3", "partial"),
        ("4", "not_applicable"),
        ("5", "unknown"),
        ("6", "not_assessed"),
    ],
)
@pytest.mark.parametrize("notes", ["Verified using a test account.", ""])
def test_manual_review_records_optional_notes(answer, status, notes) -> None:
    pack = AssessmentPack.model_validate(
        {
            "id": "test-pack",
            "title": "Test assessment",
            "version": "1",
            "description": "Test.",
            "controls": [
                {
                    "id": "mfa",
                    "title": "MFA",
                    "requirement": "MFA is enforced.",
                    "question": "Is MFA enforced?",
                    "evidence_guidance": "Review the policy.",
                }
            ],
        }
    )
    answers = iter([answer, notes])
    prompts = []
    events = []

    def input_fn(message):
        prompts.append(message)
        events.append(message)
        return next(answers)

    assessment = run_manual_review(
        pack,
        {},
        "ui_review",
        input_fn=input_fn,
        output_fn=events.append,
    )

    result = assessment.controls[0]
    assert result.effective_status == status
    assert result.observations[0].method == "ui_review"
    assert result.observations[0].evidence == []
    assert result.observations[0].assessor_notes == (notes or None)
    assert prompts == ["Status [1-6]: ", "Notes (optional): "]
    assert events[events.index("Status [1-6]: ") + 1] == ""


def test_disagreeing_methods_are_reported_as_conflicting(minimal_pack) -> None:
    pack = minimal_pack
    control = pack.controls[0]
    observations = [
        Observation(
            control_id=control.id,
            method="interview",
            status="compliant",
            evidence=[Evidence(statement="Client confirmed the setting.")],
        ),
        Observation(
            control_id=control.id,
            method="configuration",
            status="non_compliant",
            evidence=[Evidence(statement="Configuration does not enable the setting.")],
        ),
    ]

    assessment = build_assessment(pack, {"gateway": "A"}, observations)

    assert assessment.controls[0].effective_status == "conflicting"
    assert len(assessment.controls[0].observations) == 2


def test_unknown_evidence_prevents_a_false_compliant_summary(minimal_pack) -> None:
    control = minimal_pack.controls[0]
    observations = [
        Observation(
            control_id=control.id,
            method="interview",
            status="compliant",
            evidence=[Evidence(statement="Client confirmed the setting.")],
        ),
        Observation(
            control_id=control.id,
            method="configuration",
            status="unknown",
            evidence=[Evidence(statement="Parser flagged a potential indicator.")],
        ),
    ]

    assessment = build_assessment(minimal_pack, {"gateway": "A"}, observations)

    assert assessment.controls[0].effective_status == "needs_review"


def test_inapplicable_control_is_explicitly_recorded(minimal_pack) -> None:
    assessment = build_assessment(minimal_pack, {"gateway": "B"}, [])

    assert assessment.controls[0].effective_status == "not_applicable"
    assert assessment.controls[0].observations[0].method == "applicability"


def test_missing_applicability_context_is_not_misreported_as_not_applicable(
    minimal_pack,
) -> None:
    assessment = build_assessment(minimal_pack, {}, [])

    assert assessment.controls[0].effective_status == "not_assessed"


@pytest.mark.parametrize("method", ["configuration", "applicability"])
def test_decisive_non_manual_observation_requires_evidence(method) -> None:
    with pytest.raises(ValueError, match="require at least one evidence item"):
        Observation(
            control_id="mfa",
            method=method,
            status="not_applicable",
        )


def test_repeated_control_results_keep_each_platform_scope_separate() -> None:
    pack = AssessmentPack.model_validate(
        {
            "id": "scoped-pack",
            "title": "Scoped assessment",
            "version": "1",
            "description": "Test.",
            "context": [
                {
                    "id": "platforms",
                    "label": "Platforms",
                    "options": ["iOS", "Android"],
                    "multiple": True,
                }
            ],
            "controls": [
                {
                    "id": "mfa",
                    "title": "MFA",
                    "requirement": "MFA is enforced.",
                    "question": "Is MFA enforced?",
                    "evidence_guidance": "Review the policy.",
                    "repeat_for": ["platforms"],
                }
            ],
        }
    )
    observations = [
        Observation(
            control_id="mfa",
            scope={"platforms": "iOS"},
            method="ui_review",
            status="compliant",
            evidence=[Evidence(statement="MFA is enabled on iOS.")],
        ),
        Observation(
            control_id="mfa",
            scope={"platforms": "Android"},
            method="ui_review",
            status="non_compliant",
            evidence=[Evidence(statement="MFA is not enabled on Android.")],
        ),
    ]

    assessment = build_assessment(
        pack,
        {"platforms": ["iOS", "Android"]},
        observations,
    )

    assert [
        (result.scope["platforms"], result.effective_status)
        for result in assessment.controls
    ] == [("iOS", "compliant"), ("Android", "non_compliant")]


def test_multi_choice_context_retries_duplicate_selections() -> None:
    answers = iter(["1,1", "1,2"])
    output: list[str] = []

    context = collect_context(
        [
            ContextField(
                id="platforms",
                label="Platforms",
                options=["iOS", "Android"],
                multiple=True,
                required=True,
            )
        ],
        input_fn=lambda _prompt: next(answers),
        output_fn=output.append,
    )

    assert context == {"platforms": ["iOS", "Android"]}
    error = output.index("Select valid option number(s).")
    assert output[error - 1:error + 2] == ["", "Select valid option number(s).", ""]


def test_native_context_uses_spaced_guided_layout() -> None:
    answers = iter(["1", "Example"])
    output: list[str] = []
    context = collect_context(
        [
            ContextField(id="platform", label="Platform", options=["A", "B"]),
            ContextField(id="organization", label="Organization"),
        ],
        input_fn=lambda _prompt: next(answers),
        output_fn=output.append,
    )

    assert context == {"platform": "A", "organization": "Example"}
    assert output[:7] == [
        "[CONTEXT 1/2]", "", "Platform", "", "  1. A", "  2. B", ""
    ]
    assert output[7:] == ["", "[CONTEXT 2/2]", "", "Organization", "", ""]


def test_native_review_separates_guidance_and_shows_progress(minimal_pack) -> None:
    answers = iter(["2", "MFA is disabled."])
    output: list[str] = []
    assessment = run_manual_review(
        minimal_pack,
        {"gateway": "A"},
        "ui_review",
        input_fn=lambda _prompt: next(answers),
        output_fn=output.append,
    )

    assert assessment.controls[0].effective_status == "non_compliant"
    assert output[0].startswith("Progress:")
    assert output[0].endswith("1/1")
    assert output[1:8] == [
        "", "MFA", "", "Is MFA enforced?", "", "Evidence: Review the policy.", ""
    ]
    assert output[8:10] == ["Expected: MFA is enforced.", ""]
    assert output[10] == (
        "1. Compliant\n2. Non-compliant\n3. Partially compliant\n"
        "4. Not applicable\n5. Unknown\n6. Not assessed"
    )
    assert output[11] == ""
    assert output[-2].endswith("1/1 completed")
    assert output[-1] == ""
