"""Review security-relevant fields in Barracuda forwarding rule sets."""

from audit_workbench.firewall.analysis.any_any import _wildcard_families, find_unrestricted_allow_rules
from audit_workbench.firewall.analysis.assessment_context import find_temporary_access
from audit_workbench.firewall.analysis.policy_logging import find_policy_logging_gaps
from audit_workbench.firewall.analysis.services import (
    LEGACY_NAMES,
    LEGACY_PORTS,
    port_ranges_match,
)
from audit_workbench.firewall.common.finding_definitions import load_finding_definitions
from audit_workbench.firewall.models.finding import Finding
from audit_workbench.firewall.models.firewall import FirewallConfig
from audit_workbench.firewall.models.rule import FirewallRule

_LEGACY_NAMES = LEGACY_NAMES | {"any"}


def _network_families(
    values: list[str], config: FirewallConfig, visited: frozenset[str] = frozenset()
) -> set[int]:
    families: set[int] = set()
    for value in values:
        if value in visited or value in config.excluded_address_groups:
            continue
        if value in config.address_groups:
            families.update(_network_families(
                config.address_groups[value], config, visited | {value}
            ))
        elif value not in config.address_definitions:
            families.update(_wildcard_families(value))
    return families


def _expand(entries: list[str], config: FirewallConfig, visited: frozenset[str] = frozenset()) -> list[str]:
    """Resolve service references to protocol and port entries."""
    result: list[str] = []
    for entry in entries:
        key = entry.casefold()
        if key in visited:
            continue
        definition = next(
            (
                fields for name, fields in config.service_definitions.items()
                if name.casefold() == key
            ),
            None,
        )
        if definition is not None:
            result.extend(_expand(definition.get("entries", []), config, visited | {key}))
        else:
            result.append(entry)
    return list(dict.fromkeys(result))


def _legacy_services(rule_services: list[str], config: FirewallConfig) -> list[str]:
    matched = []
    for entry in _expand(rule_services, config):
        protocol, separator, ports = entry.partition(": ")
        if separator and protocol in {"TCP", "UDP"}:
            if "*" in ports.split() or port_ranges_match([ports], LEGACY_PORTS):
                matched.append(entry)
        elif entry.casefold() in _LEGACY_NAMES:
            matched.append(entry)
    return matched


def find_legacy_services(config: FirewallConfig) -> list[Finding]:
    definition = load_finding_definitions()["legacy-service-policy"]
    matches = [
        (rule, services)
        for rule in config.rules
        if rule.enabled and rule.action == "allow"
        and (services := _legacy_services(rule.services, config))
    ]
    if not matches:
        return []
    rule_ids = [f"{rule.id} ({rule.name})" if rule.name else rule.id for rule, _ in matches]
    services = sorted({service for _, matched in matches for service in matched})
    return [
        Finding(
            id=definition.id,
            title=definition.title,
            category=definition.category,
            severity=definition.severity,
            description=definition.description.format(
                rule_ids=", ".join(rule_ids), services=", ".join(services)
            ),
            impact=definition.impact,
            recommendation=definition.recommendation,
            affected_objects=[f"Rule {rule_id}" for rule_id in rule_ids],
            data={
                "rules": [
                    {
                        "id": label,
                        "source_addresses": rule.source_addresses,
                        "destination_addresses": rule.destination_addresses,
                        "services": rule.services,
                        "resolved_services": matched,
                    }
                    for label, (rule, matched) in zip(rule_ids, matches)
                ]
            },
            sureformat_id=definition.sureformat_id,
        )
    ]


def run_barracuda_checks(config: FirewallConfig) -> list[Finding]:
    def endpoint_families(rule: FirewallRule, side: str) -> set[int]:
        return _network_families(rule.metadata[f"barracuda_{side}_candidates"], config)

    return (
        find_unrestricted_allow_rules(config, endpoint_families)
        + find_policy_logging_gaps(config)
        + find_legacy_services(config)
        + find_temporary_access(config)
    )
