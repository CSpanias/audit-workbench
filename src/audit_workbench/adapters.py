"""Adapter contract for product-specific configuration parsers."""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from importlib.metadata import entry_points
from pathlib import Path
from typing import Protocol

from audit_workbench.models import AssessmentPack, ContextValue, Observation

ENTRY_POINT_GROUP = "audit_workbench.configuration_adapters"


@dataclass(frozen=True)
class AdapterResult:
    observations: Sequence[Observation]
    notes: Sequence[str] = ()


class ConfigurationAdapter(Protocol):
    """Translate a supported configuration file into normalized observations."""

    name: str

    def supports(self, source: Path) -> bool:
        """Return whether this adapter can parse the supplied source file."""

    def collect_observations(
        self,
        source: Path,
        pack: AssessmentPack,
        context: Mapping[str, ContextValue],
    ) -> AdapterResult:
        """Parse the source and return evidence-linked control observations."""


def find_configuration_adapter(source: Path) -> ConfigurationAdapter:
    if not source.is_file():
        raise FileNotFoundError(f"Configuration file does not exist: {source}")

    adapters = [
        entry_point.load()()
        for entry_point in entry_points(group=ENTRY_POINT_GROUP)
    ]
    matching = [adapter for adapter in adapters if adapter.supports(source)]
    if not matching:
        raise ValueError(
            f"No installed configuration adapter supports {source.name}. "
            "Install a compatible adapter and retry."
        )
    if len(matching) > 1:
        names = ", ".join(sorted(adapter.name for adapter in matching))
        raise ValueError(
            f"More than one configuration adapter supports {source.name}: {names}."
        )
    return matching[0]
