"""Review explicitly disabled policy logging."""

from audit_workbench.firewall.common.finding_definitions import load_finding_definitions
from audit_workbench.firewall.models.finding import Finding
from audit_workbench.firewall.models.firewall import FirewallConfig


def find_policy_logging_gaps(config: FirewallConfig) -> list[Finding]:
    rules = [
        rule for rule in config.rules
        if rule.enabled
        and rule.action.lower() in {"accept", "allow", "permit", "trust", "proxy", "deny"}
        and rule.logging and rule.logging.lower() in {"disable", "off"}
    ]
    if not rules:
        return []
    definition = load_finding_definitions()["policy-logging-gap"]
    ids = [rule.id for rule in rules]
    return [
        Finding(
            id=definition.id,
            title=definition.title,
            category=definition.category,
            severity=definition.severity,
            description=definition.description.format(rule_ids=", ".join(ids)),
            impact=definition.impact,
            recommendation=definition.recommendation,
            affected_objects=[f"Policy {rule_id}" for rule_id in ids],
            data={"rules": ids, "logging_values": [rule.logging for rule in rules]},
            sureformat_id=definition.sureformat_id,
        )
    ]
