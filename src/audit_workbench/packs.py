"""Load and validate built-in assessment packs."""

from importlib.resources import files
from typing import Any

import yaml
from pydantic import ValidationError

from audit_workbench.models import AssessmentPack

BUILTIN_PACKS = ("barracuda-remote-access", "firewall-configuration")


class PackLoadError(ValueError):
    """Raised when an assessment pack cannot be loaded or validated."""


def load_builtin_pack(pack_id: str) -> AssessmentPack:
    if pack_id not in BUILTIN_PACKS:
        raise PackLoadError(
            f"Unknown assessment pack {pack_id!r}. Available packs: "
            f"{', '.join(BUILTIN_PACKS)}."
        )
    resource = files("audit_workbench").joinpath(
        "data", "packs", f"{pack_id}.yaml"
    )
    try:
        raw: Any = yaml.safe_load(resource.read_text(encoding="utf-8"))
    except OSError as error:
        raise PackLoadError(f"Unable to read assessment pack {pack_id}: {error}") from error
    except yaml.YAMLError as error:
        raise PackLoadError(f"Invalid YAML in assessment pack {pack_id}: {error}") from error

    if not isinstance(raw, dict):
        raise PackLoadError(f"Assessment pack {pack_id} must contain a YAML mapping")
    try:
        return AssessmentPack.model_validate(raw)
    except ValidationError as error:
        raise PackLoadError(f"Invalid assessment pack {pack_id}:\n{error}") from error
