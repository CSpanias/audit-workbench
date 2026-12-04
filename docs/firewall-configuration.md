# Firewall configuration review

Select **Firewall**, then **Configuration file**, and enter the path to the
supplied file. The tool detects the vendor and writes timestamped JSON and HTML
reports. Findings are indicators for assessor review, not proof of effective
reachability or exploitation.

| Input | Current support |
| --- | --- |
| FortiOS text backup | Parses supported configuration sections and runs FortiGate checks. VDOM-scoped exports are not supported. |
| Cisco ASA/FTD text export | Parses supported interfaces, objects and ACLs; checks cover bound ACL entries only. |
| WatchGuard Firebox Configuration Report PDF | Inventories the policy summary only. Rule addresses, services and detailed settings are not parsed, and no security checks are run. |

Cisco checks do not establish policy order, routing, dynamic object contents,
NAT reachability or effective management access. Unsupported ACLs and service
expressions are reported as parsing warnings. A standard ACL can serve
non-firewall purposes and is excluded from firewall rule checks.

FortiGate checks cover selected policy, administrative access, logging,
authentication and time-source indicators. They do not prove runtime state,
business purpose or reachability. Review the warnings and validate findings
against the source and the actual environment.

## Assessment hosts

Optionally enter assessment host IP addresses as a comma-separated list. A rule
is excluded from automated findings only when its source or destination is
resolved entirely to the supplied individual hosts. Shared, unresolved or
dynamic scopes do not establish a dedicated rule. The JSON report records
matches, unresolved references and excluded rules. Firebox PDF inventories
do not include rule addresses, so host matching is unavailable.

The tool extracts selected configuration fields and does not intentionally
export administrator passwords, authentication secrets, SNMP community values
or private keys. Reports can still contain sensitive network and policy
details and must be protected accordingly.
