"""Evidence-based review indicators for Cisco access lists."""

from dataclasses import replace
import re

from audit_workbench.firewall.analysis.any_any import find_unrestricted_allow_rules
from audit_workbench.firewall.analysis.assessment_context import (
    _resolve,
    exclude_assessment_rules,
    find_temporary_access,
)
from audit_workbench.firewall.analysis.services import (
    LEGACY_NAMES,
    LEGACY_PORTS,
    matching_rule_services,
    service_matches,
)
from audit_workbench.firewall.common.finding_definitions import load_finding_definitions
from audit_workbench.firewall.models.finding import Finding, FindingDefinition
from audit_workbench.firewall.models.firewall import FirewallConfig
from audit_workbench.firewall.models.rule import FirewallRule

_WILDCARDS = {"any", "any4", "any6", "0.0.0.0/0", "::/0"}


def _label(rule: FirewallRule) -> str:
    acl = rule.metadata.get("acl", "")
    rule_id = rule.metadata.get("rule_id", "")
    if rule_id and rule.name and rule.name != acl:
        return f"{rule.name} ({acl} / rule-id {rule_id})"
    return rule.id


def _resolved_services(
    services: list[str], config: FirewallConfig, visited: set[str] | None = None
) -> list[str]:
    visited = visited or set()
    result: list[str] = []
    for service in services:
        key = service.casefold()
        if key in visited:
            continue
        seen = visited | {key}
        group = next(
            (members for name, members in config.service_groups.items() if name.casefold() == key),
            None,
        )
        definition = next(
            (fields for name, fields in config.service_definitions.items() if name.casefold() == key),
            None,
        )
        if group is not None:
            result.extend(_resolved_services(group, config, seen))
        elif definition is not None:
            for protocol, ports in definition.items():
                if protocol.endswith("-portrange"):
                    result.extend(f"{protocol.removesuffix('-portrange').upper()}/{port}" for port in ports)
        else:
            result.append("IP (all protocols)" if key == "all" else service)
    return list(dict.fromkeys(result))


def _group_rules(
    rules: list[tuple[FirewallRule, list[str]]], config: FirewallConfig
) -> list[dict[str, object]]:
    grouped: dict[tuple[object, ...], dict[str, object]] = {}
    for rule, services in rules:
        label = _label(rule)
        key = (
            label, tuple(rule.source_addresses), tuple(rule.destination_addresses),
            tuple(services), rule.action,
        )
        path = (
            f"{', '.join(rule.source_zones) or 'Not specified'}"
            f" → {', '.join(rule.destination_zones) or 'Not specified'}"
        )
        if key not in grouped:
            grouped[key] = {
                "id": label,
                "source_addresses": rule.source_addresses,
                "destination_addresses": rule.destination_addresses,
                "services": services,
                "resolved_services": _resolved_services(services, config),
                "interface_paths": [],
                "acl_entries": [],
            }
        paths = grouped[key]["interface_paths"]
        entries = grouped[key]["acl_entries"]
        assert isinstance(paths, list) and isinstance(entries, list)
        if path not in paths:
            paths.append(path)
        entries.append(rule.id)
    return list(grouped.values())


def _indicator(
    definition: FindingDefinition,
    rules: list[FirewallRule],
    config: FirewallConfig,
) -> Finding:
    labels = list(dict.fromkeys(_label(rule) for rule in rules))
    return Finding(
        id=definition.id,
        title=definition.title,
        category=definition.category,
        severity=definition.severity,
        description=definition.description.format(rule_ids=", ".join(labels)),
        impact=definition.impact,
        recommendation=definition.recommendation,
        affected_objects=[f"Rule {label}" for label in labels],
        data={"rules": _group_rules([(rule, rule.services) for rule in rules], config)},
        sureformat_id=definition.sureformat_id,
    )


def _external_zone(rule: FirewallRule, config: FirewallConfig) -> bool:
    for zone in rule.source_zones:
        names = [zone, *config.zones.get(zone, [])]
        if any(
            any(term in name.casefold() for term in ("outside", "internet", "untrust", "wan"))
            for name in names
        ):
            return True
    return False


def _public_or_unrestricted_source(rule: FirewallRule, config: FirewallConfig) -> bool:
    for reference in rule.source_addresses:
        if reference.casefold() in _WILDCARDS:
            return True
        ranges, _ = _resolve(reference, config, set())
        if any(first.is_global and last.is_global for first, last, _ in ranges):
            return True
    return False


def _all_ip(rule: FirewallRule, config: FirewallConfig) -> bool:
    protocol = rule.metadata.get("protocol", "")
    return (
        protocol in {"ip", "any"}
        and any(service_matches(name, config, {"all"}, set()) for name in rule.services)
    ) or (
        rule.metadata.get("protocol_group")
        and service_matches(str(protocol), config, {"all"}, set())
    )


def _order_candidates(
    rules: list[FirewallRule], config: FirewallConfig
) -> list[tuple[FirewallRule, FirewallRule]]:
    candidates = []
    for index, later in enumerate(rules):
        if (
            not later.enabled or later.action != "deny" or not _all_ip(later, config)
            or later.metadata.get("conditional") or later.metadata.get("source_port_restricted")
            or later.metadata.get("explicit_acl_line")
        ):
            continue
        for earlier in rules[:index]:
            if (
                earlier.enabled
                and earlier.action in {"permit", "trust"}
                and earlier.metadata.get("acl") == later.metadata.get("acl")
                and earlier.metadata.get("rule_id") != later.metadata.get("rule_id")
                and earlier.source_zones == later.source_zones
                and earlier.destination_zones == later.destination_zones
                and earlier.source_addresses == later.source_addresses
                and earlier.destination_addresses == later.destination_addresses
                and not earlier.metadata.get("conditional")
                and not earlier.metadata.get("source_port_restricted")
                and not earlier.metadata.get("explicit_acl_line")
                and _all_ip(earlier, config)
            ):
                candidates.append((earlier, later))
                break
    return candidates


def run_cisco_checks(
    config: FirewallConfig, assessment_ips: list[str] | None = None
) -> list[Finding]:
    """Review enabled, bound ACL entries without claiming runtime reachability."""
    original = config
    original_bound = [rule for rule in config.rules if rule.metadata.get("bindings")]
    config, _ = exclude_assessment_rules(config, assessment_ips)
    bound = [rule for rule in config.rules if rule.metadata.get("bindings")]
    findings = find_unrestricted_allow_rules(replace(config, rules=bound))
    definitions = load_finding_definitions()
    legacy = [
        (rule, matching_rule_services(rule, config, LEGACY_NAMES, LEGACY_PORTS))
        for rule in bound
        if rule.enabled and rule.action in {"permit", "trust"}
    ]
    legacy = [(rule, services) for rule, services in legacy if services]
    if legacy:
        definition = definitions["legacy-service-policy"]
        rule_ids = list(dict.fromkeys(_label(rule) for rule, _ in legacy))
        services = sorted({service for _, matched in legacy for service in matched})
        findings.append(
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
                data={"rules": _group_rules(legacy, config)},
                sureformat_id=definition.sureformat_id,
            )
        )
    findings.extend(find_temporary_access(replace(original, rules=original_bound), assessment_ips))
    trusted = [rule for rule in bound if rule.enabled and rule.action == "trust"]
    if trusted:
        findings.append(_indicator(definitions["cisco-trust-review"], trusted, config))
    admin = [
        rule for rule in bound
        if rule.enabled and rule.action in {"permit", "trust"}
        and _external_zone(rule, config)
        and _public_or_unrestricted_source(rule, config)
        and matching_rule_services(rule, config, set(), {22, 23, 3389}, protocols={"tcp"})
    ]
    if admin:
        findings.append(_indicator(definitions["cisco-external-admin-review"], admin, config))
    vpn = [
        rule for rule in bound
        if rule.enabled and rule.action in {"permit", "trust"}
        and _external_zone(rule, config)
        and any(value.casefold() in _WILDCARDS for value in rule.source_addresses)
        and re.search(r"\bvpn\b", (rule.name or "").replace("_", " "), re.IGNORECASE)
    ]
    if vpn:
        findings.append(_indicator(definitions["cisco-vpn-rule-review"], vpn, config))
    order = _order_candidates(bound, config)
    if order:
        order_rules = list({rule.id: rule for pair in order for rule in pair}.values())
        finding = _indicator(definitions["cisco-order-review"], order_rules, config)
        for item in finding.data["rules"]:
            entries = item["acl_entries"]
            item["indicators"] = list(dict.fromkeys(
                f"Earlier {_label(earlier)}; later deny {_label(later)}"
                for earlier, later in order
                if earlier.id in entries or later.id in entries
            ))
        findings.append(finding)
    split_acls = {
        entry["acl"] for entry in config.vpn_split_tunnels
        if entry.get("mode") == "tunnelspecified"
    }
    split_rules = [
        rule for rule in config.rules
        if rule.metadata.get("acl") in split_acls and rule.enabled and rule.action == "permit"
        and any(value.casefold() in _WILDCARDS for value in rule.destination_addresses)
    ]
    if split_rules:
        finding = _indicator(definitions["cisco-split-tunnel-review"], split_rules, config)
        for item in finding.data["rules"]:
            acls = {
                rule.metadata["acl"] for rule in split_rules
                if rule.id in item["acl_entries"]
            }
            item["indicators"] = [
                f"Group policy {entry['policy']} (split mode {entry['mode']})"
                for entry in config.vpn_split_tunnels if entry["acl"] in acls
            ]
        findings.append(finding)
    return findings
