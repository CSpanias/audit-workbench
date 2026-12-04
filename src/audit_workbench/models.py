"""Validated assessment packs, evidence, and normalized results."""

from datetime import datetime, timezone
from typing import Literal
from uuid import uuid4

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    computed_field,
    model_validator,
)

AssessmentMethod = Literal["interview", "ui_review", "configuration"]
ObservationMethod = Literal["interview", "ui_review", "configuration", "applicability"]
ContextValue = str | list[str]
ObservationStatus = Literal[
    "compliant",
    "non_compliant",
    "partial",
    "not_applicable",
    "unknown",
    "not_assessed",
]
EffectiveStatus = Literal[
    "compliant",
    "non_compliant",
    "partial",
    "not_applicable",
    "needs_review",
    "unknown",
    "not_assessed",
    "conflicting",
]

_DECISIVE_STATUSES = {
    "compliant",
    "non_compliant",
    "partial",
    "not_applicable",
}


def resolve_status(statuses: list[ObservationStatus]) -> EffectiveStatus:
    decisive = set(statuses) & _DECISIVE_STATUSES
    if len(decisive) > 1:
        return "conflicting"
    if decisive:
        if "unknown" in statuses:
            return "needs_review"
        return next(iter(decisive))  # type: ignore[return-value]
    if "unknown" in statuses:
        return "unknown"
    return "not_assessed"


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ContextField(StrictModel):
    id: str = Field(pattern=r"^[a-z][a-z0-9_]*$")
    label: str = Field(min_length=1)
    required: bool = False
    options: list[str] = Field(default_factory=list)
    multiple: bool = False

    @model_validator(mode="after")
    def validate_options(self) -> "ContextField":
        if len(self.options) != len(set(self.options)):
            raise ValueError("Context field options must be unique")
        if self.multiple and not self.options:
            raise ValueError("Multi-select context fields must define options")
        return self


class Control(StrictModel):
    id: str = Field(pattern=r"^[a-z][a-z0-9-]*$")
    title: str = Field(min_length=1)
    requirement: str = Field(min_length=1)
    question: str = Field(min_length=1)
    evidence_guidance: str = Field(min_length=1)
    applies_when: dict[str, list[str]] = Field(default_factory=dict)
    repeat_for: list[str] = Field(default_factory=list)
    methods: list[AssessmentMethod] = Field(
        default_factory=lambda: ["interview", "ui_review", "configuration"]
    )


class AssessmentPack(StrictModel):
    id: str = Field(pattern=r"^[a-z0-9][a-z0-9-]*$")
    title: str = Field(min_length=1)
    version: str = Field(min_length=1)
    description: str = Field(min_length=1)
    context: list[ContextField] = Field(default_factory=list)
    controls: list[Control] = Field(min_length=1)

    @model_validator(mode="after")
    def validate_pack(self) -> "AssessmentPack":
        context_by_id = {field.id: field for field in self.context}
        control_ids = [control.id for control in self.controls]
        if len(context_by_id) != len(self.context):
            raise ValueError("Context field ids must be unique")
        if len(control_ids) != len(set(control_ids)):
            raise ValueError("Control ids must be unique")

        for control in self.controls:
            unknown_fields = set(control.applies_when) - set(context_by_id)
            unknown_repeat_fields = set(control.repeat_for) - set(context_by_id)
            if unknown_fields:
                raise ValueError(
                    f"{control.id} references unknown context field(s): "
                    f"{', '.join(sorted(unknown_fields))}"
                )
            if unknown_repeat_fields:
                raise ValueError(
                    f"{control.id} repeats over unknown context field(s): "
                    f"{', '.join(sorted(unknown_repeat_fields))}"
                )
            if len(control.repeat_for) != len(set(control.repeat_for)):
                raise ValueError(f"{control.id} has duplicate repeat_for fields")
            for field_id in control.repeat_for:
                if not context_by_id[field_id].options:
                    raise ValueError(
                        f"{control.id} can only repeat over choice context fields"
                    )
            for field_id, values in control.applies_when.items():
                if not values:
                    raise ValueError(
                        f"{control.id} must define at least one applicability value for {field_id}"
                    )
                options = context_by_id[field_id].options
                if options and not set(values).issubset(options):
                    raise ValueError(
                        f"{control.id} references unknown option(s) for {field_id}"
                    )
        return self


class Evidence(StrictModel):
    statement: str = Field(min_length=1)
    source_reference: str | None = None


class Observation(StrictModel):
    control_id: str
    scope: dict[str, str] = Field(default_factory=dict)
    method: ObservationMethod
    status: ObservationStatus
    evidence: list[Evidence] = Field(default_factory=list)
    assessor_notes: str | None = None
    recorded_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    @model_validator(mode="after")
    def validate_supporting_evidence(self) -> "Observation":
        if (
            self.method not in {"interview", "ui_review"}
            and self.status in _DECISIVE_STATUSES
            and not self.evidence
        ):
            raise ValueError(
                f"{self.status} observations require at least one evidence item"
            )
        if self.method == "applicability" and self.status not in {
            "not_applicable",
            "not_assessed",
        }:
            raise ValueError(
                "Applicability observations must be not_applicable or not_assessed"
            )
        return self


class ControlResult(StrictModel):
    control_id: str
    scope: dict[str, str] = Field(default_factory=dict)
    title: str
    requirement: str
    observations: list[Observation] = Field(default_factory=list)

    @model_validator(mode="after")
    def validate_observation_ids(self) -> "ControlResult":
        if any(
            item.control_id != self.control_id or item.scope != self.scope
            for item in self.observations
        ):
            raise ValueError("Observation control ids and scopes must match the result")
        return self

    @computed_field
    @property
    def effective_status(self) -> EffectiveStatus:
        return resolve_status([item.status for item in self.observations])


class Assessment(StrictModel):
    id: str = Field(default_factory=lambda: str(uuid4()))
    pack_id: str
    pack_title: str
    pack_version: str
    started_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    context: dict[str, ContextValue] = Field(default_factory=dict)
    collection_notes: list[str] = Field(default_factory=list)
    controls: list[ControlResult]

    @model_validator(mode="after")
    def validate_control_ids(self) -> "Assessment":
        control_scopes = [
            (control.control_id, tuple(sorted(control.scope.items())))
            for control in self.controls
        ]
        if len(control_scopes) != len(set(control_scopes)):
            raise ValueError("Assessment control and scope pairs must be unique")
        return self
