# Firewall configuration review

Select **Firewall**, then **Configuration file**, and enter the path to the
supplied file. The tool detects the vendor and writes timestamped JSON and HTML
reports. Findings are indicators for assessor review, not proof of effective
reachability or exploitation.

| Input | Current support |
| --- | --- |
| FortiOS text backup | Parses supported configuration sections and runs FortiGate checks. VDOM-scoped exports are not supported. |
| Cisco ASA/FTD text export | Parses supported interfaces, objects, ACLs and selected VPN group-policy references. Access checks cover bound ACL entries. |
| WatchGuard Firebox Configuration Report PDF | Reviews policy logging and temporary-access names from the summary, and literal Any endpoints in supported policy detail tables. Other addresses, services and detailed settings are not parsed. |
| Barracuda forwarding rule-set export (`.fwrule7` or text) | Flags enabled allow rules with unrestricted endpoints, including nested network objects, selected legacy services, explicitly disabled rule logging and potential temporary access by enabled pass-rule names and comments. |

Barracuda support is based on the `RuleSet` forwarding-rule export format, not a
complete firewall backup. The HTML report focuses on findings; JSON includes
the parsed rule and object inventory. Network objects with exclusions are not
treated as unrestricted. External and dynamic objects, exclusions, user and
interface restrictions, schedules, NAT, central logging, routing and effective
rule order require independent validation. Additional
rule lists are not assessed. The export does not establish effective access or
reachability. Unsupported entries are identified in the inventory; do not treat
an empty field or the absence of a finding as an unrestricted or compliant rule.

Cisco reviews identify supported FTD policy names and group expanded entries
in selected findings. Review indicators cover temporary access, Trust actions,
potential external administrative access, VPN-named rules and exact potential
allow-before-deny overlaps. Referenced extended split-tunnel ACLs with
unrestricted destinations are also highlighted. These indicators do not
establish effective policy order, which networks are tunnelled, routing,
dynamic object contents, NAT reachability or effective management access.
Order comparisons skip entries with explicit ACL line numbers or unsupported
qualifiers. Unsupported ACLs and service expressions are reported as parsing
warnings. Standard ACLs are excluded from checks, including split-tunnel
checks. Cisco VPN, administrator, authentication-server and NAT inventories
are incomplete. Firmware vulnerability checks are not performed.

Reports show the coverage and limitations for each review area. A partial
check does not establish that all controls in that area were assessed.

FortiGate checks cover selected policy, administrative access, logging,
authentication and time-source indicators. They also flag an explicitly
unrestricted SSL VPN source and exact potential allow-before-deny overlaps
for supported uncomplicated policies. They do not prove runtime state,
business purpose or reachability. Review the warnings and validate findings
against the source and the actual environment.

## Assessment hosts

Optionally enter assessment host IP addresses as a comma-separated list. A rule
is excluded from ordinary automated checks only when its source or destination
is resolved entirely to the supplied individual hosts. Entries may still
appear as temporary-access review indicators so that testing rules can be
reviewed after the assessment. Shared, unresolved or dynamic scopes do not
establish a dedicated rule. The JSON report records matches, unresolved
references and excluded rules. Firebox PDF parsing does not resolve rule
addresses, so host matching is unavailable. Barracuda host matching and
automatic assessment-rule exclusions are also unavailable.

The tool extracts selected configuration fields and does not intentionally
export administrator passwords, authentication secrets, SNMP community values
or private keys. Reports can still contain sensitive network and policy
details and must be protected accordingly.
