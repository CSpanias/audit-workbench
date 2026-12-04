"""Adapter for the existing firewall-audit parser and analysis package."""

from collections import defaultdict
from collections.abc import Mapping
from pathlib import Path
from audit_workbench.adapters import AdapterResult
from audit_workbench.models import (
    AssessmentPack,
    ContextValue,
    Evidence,
    Observation,
)


class FirewallAuditAdapter:
    name = "firewall-audit"
    _supported_suffixes = {".conf", ".cfg", ".txt", ".log", ".pdf"}

    def supports(self, source: Path) -> bool:
        return source.suffix.casefold() in self._supported_suffixes

    def collect_observations(
        self,
        source: Path,
        pack: AssessmentPack,
        context: Mapping[str, ContextValue],
    ) -> AdapterResult:
        try:
            from analysis.cisco_checks import run_cisco_checks
            from analysis.fortigate_checks import run_fortigate_checks
            from common.vendor_detection import VendorDetector
            from parsers.factory import ParserFactory
        except ModuleNotFoundError as error:
            raise ValueError(
                'Firewall parser dependencies are missing. Install with '
                '`python -m pip install "audit-workbench[firewall]"`.'
            ) from error

        vendor = VendorDetector.detect(str(source))
        parser = ParserFactory.get_parser(vendor)
        config = parser.parse(str(source))
        notes = [
            f"Detected firewall vendor: {vendor}.",
            "Parser indicators require validation; they do not prove external reachability or exploitability.",
        ]
        notes.extend(config.parse_warnings)

        if not config.checks_supported:
            notes.append(
                "The detected configuration supports inventory only; automated security checks were not run."
            )
            return AdapterResult(observations=(), notes=tuple(notes))

        raw_ips = context.get("assessment_ips", "")
        assessment_ips = (
            [address.strip() for address in raw_ips if address.strip()]
            if isinstance(raw_ips, list)
            else [address.strip() for address in raw_ips.split(",") if address.strip()]
        )
        if vendor == "fortigate":
            findings = run_fortigate_checks(config, assessment_ips or None)
        elif vendor == "cisco":
            findings = run_cisco_checks(config, assessment_ips or None)
        elif vendor == "watchguard":
            findings = []
            notes.append(
                "The WatchGuard parser provides policy inventory only; no automated security checks were run."
            )
        else:
            raise ValueError(
                f"No firewall security checks are available for detected vendor {vendor!r}."
            )

        controls_by_id = {control.id: control for control in pack.controls}
        grouped: dict[str, list[Evidence]] = defaultdict(list)
        for finding in findings:
            control = controls_by_id.get(finding.id)
            if control is None:
                notes.append(
                    f"Parser finding {finding.id!r} has no matching assessment control and was omitted."
                )
                continue
            if "configuration" not in control.methods:
                notes.append(
                    f"Control {control.id!r} does not accept configuration evidence; its parser finding was omitted."
                )
                continue
            statement = (
                f"Potential indicator: {finding.title}. {finding.description} "
                f"Severity assigned by the parser: {finding.severity}. "
                f"Recommended review: {finding.recommendation}"
            )
            grouped[finding.id].append(
                Evidence(
                    statement=statement,
                    source_reference=", ".join(finding.affected_objects)
                    or source.name,
                )
            )

        observations = [
            Observation(
                control_id=control_id,
                method="configuration",
                status="unknown",
                evidence=evidence,
                assessor_notes="Validate the indicator against the live configuration and engagement requirements.",
            )
            for control_id, evidence in sorted(grouped.items())
        ]
        return AdapterResult(observations=observations, notes=tuple(notes))
