"""Shared assessment flow and evidence reconciliation."""

from collections import defaultdict
from collections.abc import Callable, Iterable, Mapping, Sequence
from itertools import product
from typing import Literal

from audit_workbench.models import (
    Assessment,
    AssessmentPack,
    Control,
    ControlResult,
    ContextField,
    ContextValue,
    Evidence,
    Observation,
)
from audit_workbench.guided.ui import emit, emit_detail, emit_progress, prompt

_ANSWERS = {
    "1": "compliant",
    "2": "non_compliant",
    "3": "partial",
    "4": "not_applicable",
    "5": "unknown",
    "6": "not_assessed",
}
ManualMethod = Literal["interview", "ui_review"]


def applies(
    conditions: Mapping[str, list[str]],
    context: Mapping[str, ContextValue],
) -> bool:
    return _applicability(conditions, context) is True


def _applicability(
    conditions: Mapping[str, list[str]],
    context: Mapping[str, ContextValue],
) -> bool | None:
    missing_context = False
    for field_id, allowed_values in conditions.items():
        value = context.get(field_id)
        if value is None or value == "" or value == []:
            missing_context = True
            continue
        values = value if isinstance(value, list) else [value]
        if not any(candidate in allowed_values for candidate in values):
            return False
    return None if missing_context else True


def _scope_is_ready(
    control: Control,
    context: Mapping[str, ContextValue],
) -> bool:
    return all(
        context.get(field_id) not in (None, "", [])
        for field_id in control.repeat_for
    )


def _scope_instances(
    control: Control,
    context: Mapping[str, ContextValue],
) -> list[dict[str, str]]:
    if not control.repeat_for:
        return [{}]

    scope_options = []
    for field_id in control.repeat_for:
        value = context.get(field_id)
        values = value if isinstance(value, list) else [value]
        scope_options.append(
            [
                (field_id, str(candidate))
                for candidate in values
                if candidate is not None
            ]
        )
    if any(not options for options in scope_options):
        return [{}]
    return [
        dict(combination)
        for combination in product(*scope_options)
    ]


def collect_context(
    fields: Iterable[ContextField],
    input_fn: Callable[[str], str] | None = None,
    output_fn: Callable[[str], None] | None = None,
) -> dict[str, ContextValue]:
    context: dict[str, ContextValue] = {}
    fields = list(fields)
    for current, field in enumerate(fields, start=1):
        emit(f"[CONTEXT {current}/{len(fields)}]", output_fn, "bold cyan")
        emit("", output_fn)
        while True:
            emit(field.label, output_fn, "bold")
            emit("", output_fn)
            if field.options:
                for index, option in enumerate(field.options, start=1):
                    emit(f"  {index}. {option}", output_fn, "cyan")
                emit("", output_fn)
                prompt_text = (
                    "Select one or more options (comma-separated): "
                    if field.multiple
                    else "Select an option: "
                )
            else:
                prompt_text = "> "
            value = prompt(prompt_text, input_fn).strip()
            if not value and field.required:
                emit("A value is required.", output_fn, "red")
                continue
            if value:
                if field.options:
                    try:
                        selections = [
                            int(part.strip()) for part in value.split(",")
                        ]
                        if (
                            any(
                                index < 1 or index > len(field.options)
                                for index in selections
                            )
                            or len(selections) != len(set(selections))
                            or (not field.multiple and len(selections) != 1)
                        ):
                            raise ValueError
                    except ValueError:
                        emit("Select valid option number(s).", output_fn, "red")
                        continue
                    selected = [field.options[index - 1] for index in selections]
                    context[field.id] = selected if field.multiple else selected[0]
                else:
                    context[field.id] = value
            break
        emit("", output_fn)
    return context


def build_assessment(
    pack: AssessmentPack,
    context: Mapping[str, ContextValue],
    observations: Iterable[Observation],
    collection_notes: Sequence[str] = (),
) -> Assessment:
    by_id = {control.id: control for control in pack.controls}
    grouped: dict[tuple[str, tuple[tuple[str, str], ...]], list[Observation]] = defaultdict(list)

    for observation in observations:
        control = by_id.get(observation.control_id)
        if control is None:
            raise ValueError(
                f"Observation references unknown control {observation.control_id!r}"
            )
        unknown_scope_fields = set(observation.scope) - set(control.repeat_for)
        if unknown_scope_fields:
            raise ValueError(
                f"Observation for {control.id} has unsupported scope field(s): "
                f"{', '.join(sorted(unknown_scope_fields))}"
            )
        if control.repeat_for and not observation.scope:
            raise ValueError(
                f"Observation for repeated control {control.id} must include its scope"
            )
        for field_id, value in observation.scope.items():
            selected = context.get(field_id)
            selected_values = selected if isinstance(selected, list) else [selected]
            if value not in selected_values:
                raise ValueError(
                    f"Observation for {control.id} has out-of-scope value "
                    f"{value!r} for {field_id}"
                )
        if observation.method != "applicability":
            method: AssessmentMethod = observation.method
            if method not in control.methods:
                raise ValueError(
                    f"Control {control.id} does not support the {method} method"
                )
        key = (observation.control_id, tuple(sorted(observation.scope.items())))
        grouped[key].append(observation)

    results = []
    expected_keys = set()
    for control in pack.controls:
        for scope in _scope_instances(control, context):
            key = (control.id, tuple(sorted(scope.items())))
            expected_keys.add(key)
            scoped_context = {**context, **scope}
            observations_for_control = grouped[key]
            applicable = _applicability(control.applies_when, scoped_context)
            if not _scope_is_ready(control, context):
                observations_for_control = [
                    Observation(
                        control_id=control.id,
                        scope=scope,
                        method="applicability",
                        status="not_assessed",
                    )
                ]
            elif applicable is False:
                if observations_for_control:
                    raise ValueError(
                        f"Observation was provided for non-applicable control "
                        f"{control.id} in scope {scope}."
                    )
                observations_for_control = [
                    Observation(
                        control_id=control.id,
                        scope=scope,
                        method="applicability",
                        status="not_applicable",
                        evidence=[
                            Evidence(
                                statement=(
                                    "Not applicable based on the collected "
                                    "assessment context."
                                )
                            )
                        ],
                    )
                ]
            elif applicable is None:
                if observations_for_control:
                    raise ValueError(
                        f"Cannot accept observations for {control.id}: "
                        "required applicability context is missing."
                    )
                observations_for_control = [
                    Observation(
                        control_id=control.id,
                        scope=scope,
                        method="applicability",
                        status="not_assessed",
                    )
                ]
            results.append(
                ControlResult(
                    control_id=control.id,
                    scope=scope,
                    title=control.title,
                    requirement=control.requirement,
                    observations=observations_for_control,
                )
            )

    unexpected_keys = set(grouped) - expected_keys
    if unexpected_keys:
        control_id, scope_key = sorted(unexpected_keys)[0]
        raise ValueError(
            f"Observation for {control_id} has a scope that is not applicable: "
            f"{dict(scope_key)}"
        )

    return Assessment(
        pack_id=pack.id,
        pack_title=pack.title,
        pack_version=pack.version,
        context=dict(context),
        collection_notes=list(collection_notes),
        controls=results,
    )


def run_manual_review(
    pack: AssessmentPack,
    context: Mapping[str, ContextValue],
    method: ManualMethod,
    input_fn: Callable[[str], str] | None = None,
    output_fn: Callable[[str], None] | None = None,
) -> Assessment:
    if method not in ("interview", "ui_review"):
        raise ValueError(f"{method} is not a manual assessment method")

    observations = []
    instances: list[tuple[Control, dict[str, str]]] = []
    for control in pack.controls:
        for scope in _scope_instances(control, context):
            scoped_context = {**context, **scope}
            if (
                not _scope_is_ready(control, context)
                or not applies(control.applies_when, scoped_context)
            ):
                continue
            if method not in control.methods:
                emit(f"Skipping {control.id}: unsupported in {method} mode.", output_fn)
                continue
            instances.append((control, scope))

    for current, (control, scope) in enumerate(instances, start=1):
        total = len(instances)
        emit_progress(current - 1, total, f"{current}/{total}", output_fn)
        emit("", output_fn)
        emit(control.title, output_fn, "bold")
        emit("", output_fn)
        emit(control.question, output_fn)
        emit("", output_fn)
        if scope:
            emit(
                "Scope: "
                + ", ".join(
                    f"{field_id}={value}"
                    for field_id, value in scope.items()
                ),
                output_fn,
                "yellow",
            )
            emit("", output_fn)
        emit_detail("Evidence", control.evidence_guidance, "blue", output_fn)
        emit("", output_fn)
        emit_detail("Expected", control.requirement, "green", output_fn)
        emit("", output_fn)
        emit(
            "1. Compliant             2. Non-compliant\n"
            "3. Partially compliant   4. Not applicable\n"
            "5. Unknown               6. Not assessed",
            output_fn,
        )
        emit("", output_fn)
        while True:
            answer = prompt("Status [1-6]: ", input_fn).strip()
            if answer in _ANSWERS:
                break
            emit("Select 1, 2, 3, 4, 5, or 6.", output_fn, "red")

        status = _ANSWERS[answer]
        evidence = []
        if status in {"compliant", "non_compliant", "partial", "not_applicable"}:
            while True:
                statement = prompt("Evidence or reason: ", input_fn).strip()
                if statement:
                    break
                emit("Evidence or a reason is required for this status.", output_fn, "red")
            source_reference = prompt(
                "Evidence location (optional, e.g. UI page or config path): ",
                input_fn,
            ).strip()
            evidence.append(
                Evidence(
                    statement=statement,
                    source_reference=source_reference or None,
                )
            )

        notes = prompt("Assessor notes (optional): ", input_fn).strip()
        observations.append(
            Observation(
                control_id=control.id,
                scope=scope,
                method=method,
                status=status,
                evidence=evidence,
                assessor_notes=notes or None,
            )
        )
        if current == total:
            emit_progress(
                current,
                total,
                f"{current}/{total} completed",
                output_fn,
            )
        emit("", output_fn)

    return build_assessment(pack, context, observations)
