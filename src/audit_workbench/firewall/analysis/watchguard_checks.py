"""Review supported fields in WatchGuard policy summaries."""

from audit_workbench.firewall.analysis.assessment_context import find_temporary_access
from audit_workbench.firewall.analysis.any_any import find_unrestricted_allow_rules
from audit_workbench.firewall.analysis.policy_logging import find_policy_logging_gaps
from audit_workbench.firewall.models.finding import Finding
from audit_workbench.firewall.models.firewall import FirewallConfig


def run_watchguard_checks(
    config: FirewallConfig, assessment_ips: list[str] | None = None
) -> list[Finding]:
    return (
        find_unrestricted_allow_rules(config)
        + find_policy_logging_gaps(config)
        + find_temporary_access(config, assessment_ips)
    )
