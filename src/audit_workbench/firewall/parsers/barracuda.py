"""Parse the policy and object inventory in Barracuda rule-set exports."""

import ipaddress
import re
from dataclasses import dataclass, field
from pathlib import Path

from audit_workbench.firewall.models.firewall import FirewallConfig
from audit_workbench.firewall.models.rule import FirewallRule


@dataclass
class _Node:
    kind: str
    fields: dict[str, str] = field(default_factory=dict)
    children: list["_Node"] = field(default_factory=list)

    def children_named(self, name: str) -> list["_Node"]:
        return [child for child in self.children if child.kind == name]


def _read_tree(text: str) -> _Node:
    stack: list[_Node] = []
    root: _Node | None = None
    for line_number, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        if line == "}":
            if not stack:
                raise ValueError(f"Unexpected closing brace on line {line_number}.")
            stack.pop()
            continue
        if match := re.fullmatch(r"([\w-]+)(=?)\{", line):
            node = _Node(match.group(1))
            if stack:
                stack[-1].children.append(node)
            elif root is None:
                root = node
            else:
                raise ValueError(f"Unexpected extra root on line {line_number}.")
            stack.append(node)
            continue
        if match := re.fullmatch(r"([\w-]+)=\{(.*)\}", line):
            if not stack or (
                match.group(1) in stack[-1].fields
                and stack[-1].fields[match.group(1)] != match.group(2)
            ):
                raise ValueError(f"Unexpected or duplicate field on line {line_number}.")
            stack[-1].fields[match.group(1)] = match.group(2)
            continue
        raise ValueError(f"Unsupported Barracuda export syntax on line {line_number}.")
    if stack or root is None or root.kind != "RuleSet":
        raise ValueError("Incomplete or unrecognised Barracuda rule-set export.")
    return root


def _section(node: _Node, name: str) -> list[_Node]:
    sections = node.children_named(name)
    if len(sections) > 1:
        raise ValueError(f"Duplicate Barracuda {name} section.")
    return sections[0].children if sections else []


def _normalise_address(value: str) -> str:
    """Convert Barracuda's trailing host-bit count to a standard CIDR prefix."""
    address, separator, bits = value.partition("/")
    if not separator or not bits.isdigit():
        return value
    try:
        network = ipaddress.ip_interface(address)
    except ValueError:
        return value
    host_bits = int(bits)
    if host_bits > network.max_prefixlen:
        return value
    prefix = network.max_prefixlen - host_bits
    return str(ipaddress.ip_network(f"{address}/{prefix}", strict=False))


def _network_members(node: _Node, section: str) -> list[str]:
    result = []
    for item in _section(node, section):
        if item.kind == "NetEntry":
            value = _normalise_address(item.fields.get("addr", ""))
        elif item.kind == "NetRef":
            value = item.fields.get("ref", "")
        else:
            value = f"[unsupported {item.kind}]"
        result.append(value or f"[unresolved {item.kind}]")
    return result


def _network_expression(node: _Node) -> list[str]:
    result = _network_members(node, "list")
    excluded = _network_members(node, "neglist")
    if excluded:
        result.append("EXCEPT: " + ", ".join(excluded))
    return result or ["[empty network set: verify]"]


def _service_expression(node: _Node) -> list[str]:
    result = []
    for item in _section(node, "list"):
        if item.kind == "ServiceRef":
            value = item.fields.get("ref", "") or "[unresolved service reference]"
        elif item.kind in {"ServiceEntryTCP", "ServiceEntryUDP"}:
            protocol = item.kind.removeprefix("ServiceEntry").upper()
            ports = item.fields.get("portLimit", "").strip() or "[unspecified ports]"
            value = f"{protocol}: {ports}"
        elif item.kind == "ServiceEntryOther":
            value = "IP protocol: " + (item.fields.get("proto", "") or "[unspecified]")
        else:
            value = f"[unsupported {item.kind}]"
        result.append(value)
    return result or ["[empty service set: verify]"]


def _rule_references(node: _Node, key: str, kind: str) -> list[str]:
    result = []
    for item in _section(node, key):
        if item.kind in {"NetRef", "ServiceRef"}:
            result.append(item.fields.get("ref", "") or f"[unresolved {item.kind}]")
        elif item.kind == "NetSet" and kind == "network":
            result.extend(_network_expression(item))
        elif item.kind == "ServiceSet" and kind == "service":
            result.extend(_service_expression(item))
        else:
            result.append(f"[unsupported {item.kind}]")
    return result


def _unrestricted_candidates(node: _Node, keys: tuple[str, ...]) -> list[str]:
    candidates = []
    for key in keys:
        for item in _section(node, key):
            if item.kind == "NetRef":
                candidates.append(item.fields.get("ref", ""))
            elif item.kind == "NetSet" and not _section(item, "neglist"):
                candidates.extend(_network_members(item, "list"))
    return candidates


class BarracudaParser:
    """Extract a conservative inventory from a Barracuda forwarding rule set."""

    def parse(self, filepath: str) -> FirewallConfig:
        root = _read_tree(Path(filepath).read_text(encoding="utf-8-sig"))
        if not root.children_named("rules"):
            raise ValueError("Barracuda export has no forwarding rules section.")
        config = FirewallConfig(vendor="Barracuda")
        config.unavailable_inventory = {
            "interfaces", "zones", "virtual_ips", "vpn_tunnels", "enabled_vpns",
            "disabled_vpns", "administrator_accounts", "central_authentication_servers",
        }
        config.parse_warnings.extend([
            "This is a rule-set export, not a complete firewall configuration. "
            "Routing, NAT, effective policy order, schedules, user and interface restrictions, "
            "central logging, management and runtime state are not assessed.",
            "Empty, external, dynamic and unsupported objects, rule flags and references "
            "must be verified in the firewall. Address and service lists are not effective access decisions.",
            "Assessment host matching and automatic rule exclusions are unavailable for Barracuda exports.",
        ])

        for item in _section(root, "netobj"):
            name = item.fields.get("name", "")
            if not name or name in config.address_definitions:
                raise ValueError("A Barracuda network object has a missing or duplicate name.")
            if item.kind == "NetSet":
                members = _network_members(item, "list")
                excluded = _network_members(item, "neglist")
                config.address_definitions[name] = {
                    "type": "network set",
                    "members": ", ".join(members) or "[empty: verify]",
                    "exclusions": ", ".join(excluded),
                }
                config.address_groups[name] = members
                if excluded:
                    config.excluded_address_groups.add(name)
            else:
                config.address_definitions[name] = {"type": f"{item.kind} (not resolved)"}
            config.objects.append(name)

        for item in _section(root, "srvobj"):
            name = item.fields.get("name", "")
            if not name or name in config.service_definitions:
                raise ValueError("A Barracuda service object has a missing or duplicate name.")
            config.service_definitions[name] = {
                "entries": _service_expression(item) if item.kind == "ServiceSet"
                else [f"[unsupported {item.kind}]"]
            }

        for index, item in enumerate(_section(root, "rules"), 1):
            if item.kind != "Rule":
                raise ValueError(f"Unsupported item in Barracuda rules section: {item.kind}.")
            disabled = item.fields.get("deactivated")
            if disabled not in {"0", "1"}:
                raise ValueError(f"Barracuda rule {index} has an unknown activation state.")
            actions = _section(item, "action")
            if len(actions) != 1:
                raise ValueError(f"Barracuda rule {index} has an ambiguous action.")
            action = actions[0]
            action_name = {"ActionPass": "allow", "ActionBlock": "deny", "ActionDeny": "deny"}.get(
                action.kind, action.kind
            )
            no_log = item.fields.get("noLog")
            if no_log is not None and no_log not in {"0", "1"}:
                raise ValueError(f"Barracuda rule {index} has an unknown logging state.")
            qualifiers = {
                key: item.fields[key]
                for key in ("srcBlock", "dstBlock", "srvBlock", "userBlock", "macBlock", "dynamic")
                if key in item.fields
            }
            if "bothWays" in action.fields:
                qualifiers["bothWays"] = action.fields["bothWays"]
            for key in ("devgroup", "revdevgroup"):
                refs = [
                    ref.fields.get("ref", "") for ref in _section(item, key)
                    if ref.fields.get("ref", "")
                ]
                if refs:
                    qualifiers[key] = ", ".join(refs)
            config.rules.append(FirewallRule(
                id=str(index),
                name=item.fields.get("name") or None,
                source_addresses=(
                    _rule_references(item, "src", "network")
                    + _rule_references(item, "srcExplicit", "network")
                ),
                destination_addresses=(
                    _rule_references(item, "dst", "network")
                    + _rule_references(item, "dstExplicit", "network")
                ),
                services=(
                    _rule_references(item, "srv", "service")
                    + _rule_references(item, "srvExplicit", "service")
                ),
                action=action_name,
                enabled=disabled == "0",
                logging={"0": "enable", "1": "disable"}.get(no_log),
                comments=item.fields.get("comment") or None,
                metadata={
                    "barracuda_qualifiers": qualifiers,
                    "barracuda_source_candidates": _unrestricted_candidates(
                        item, ("src", "srcExplicit")
                    ),
                    "barracuda_destination_candidates": _unrestricted_candidates(
                        item, ("dst", "dstExplicit")
                    ),
                },
            ))
        sublists = _section(root, "sublists")
        if sublists:
            config.parse_warnings.append(
                f"The export contains {len(sublists)} additional rule list(s); "
                "their rules and relationship to the forwarding rules are not assessed."
            )
        return config
