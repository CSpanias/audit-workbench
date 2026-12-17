"""Describe the evidence covered by each vendor's configuration checks."""

_COVERAGE = {
    "fortinet": (
        ("Access and services", "Partial", "Supported IPv4 policies, address references and services."),
        ("Temporary access", "Partial", "Rule names, comments and resolved assessment hosts."),
        ("Administration", "Partial", "Selected WAN management, VIP and administrator authentication settings."),
        ("Logging and time", "Partial", "Selected logging destinations, explicit policy logging and NTP settings."),
        ("VPN and rule order", "Partial", "Explicit single unrestricted SSL VPN source and exact potential ordering overlaps only; split tunnelling is not checked."),
        ("Inspection bypass", "Not assessed", "Inspection profiles and bypass behaviour are not evaluated."),
    ),
    "cisco": (
        ("Access and services", "Partial", "Supported bound ACL entries and resolved service groups."),
        ("Temporary access", "Partial", "Bound ACL names and resolved assessment hosts."),
        ("Administration", "Partial", "Selected administrative ports in potentially external bound ACL entries; firewall management settings are not evaluated."),
        ("Logging and time", "Partial", "Explicitly disabled logging on bound ACL entries only; central logging and NTP are not evaluated."),
        ("VPN and rule order", "Partial", "VPN-named ACLs, selected split-tunnel ACLs and exact potential ordering overlaps only."),
        ("Inspection bypass", "Partial", "Bound ACL entries with the Trust action."),
    ),
    "watchguard": (
        ("Access and services", "Partial", "Unrestricted endpoints where both explicitly list Any in unambiguous policy detail tables; other addresses, services and interfaces are not parsed."),
        ("Temporary access", "Partial", "Policy names only; assessment-host matching is unavailable."),
        ("Administration", "Not assessed", "Management access and administrator authentication are not evaluated."),
        ("Logging and time", "Partial", "Explicit policy logging in the summary only; central logging and NTP are not evaluated."),
        ("VPN and rule order", "Not assessed", "VPN configuration and policy order are not evaluated."),
        ("Inspection bypass", "Not assessed", "Inspection profiles and bypass behaviour are not evaluated."),
    ),
    "barracuda": (
        ("Access and services", "Partial", "Enabled allow rules with unrestricted endpoints, including supported nested network objects, and selected legacy services. Objects with exclusions are not treated as unrestricted; effective access and external or dynamic references are not evaluated."),
        ("Temporary access", "Partial", "Enabled pass rule names and comments only; assessment-host matching is unavailable."),
        ("Administration", "Not assessed", "Management access and administrator authentication are not included in the rule-set export."),
        ("Logging and time", "Partial", "Explicitly disabled rule logging only; central logging and time settings are not evaluated."),
        ("VPN and rule order", "Not assessed", "VPN configuration and effective policy order are not evaluated."),
        ("Inspection bypass", "Not assessed", "Inspection profiles and bypass behaviour are not evaluated."),
    ),
}


def review_coverage(vendor: str, unavailable: set[str]) -> list[dict[str, str]]:
    result = [
        {
            "area": area,
            "status": "Not assessed" if area in unavailable else status,
            "scope": (
                "No eligible entries could be evaluated. " + scope
                if area in unavailable else scope
            ),
        }
        for area, status, scope in _COVERAGE.get(vendor.casefold(), ())
    ]
    if result:
        result.append({
            "area": "Firmware vulnerabilities",
            "status": "Not assessed",
            "scope": "Firmware advisory and CVE checks are not performed.",
        })
    return result
