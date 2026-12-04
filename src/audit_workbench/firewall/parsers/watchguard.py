"""Extract policy summaries and literal wildcard indicators from Firebox PDFs."""

import re
from collections import Counter
from pathlib import Path

from pypdf import PdfReader
from pypdf.errors import PdfReadError

from audit_workbench.firewall.models.firewall import FirewallConfig
from audit_workbench.firewall.models.rule import FirewallRule

_HEADER = re.compile(r"\bOrder\s+Status\s+Action\s+Policy Name\s+Log\s+Alarm\b")
_DETAILS = re.compile(r"\bFirewall Policies Details\b")
_ROW = re.compile(r"^\s*\d+\s+(?:Enabled|Disabled)\s+")
_DETAIL_HEADER = re.compile(r"\bStatus\s+Action\s+From\s+To\s*$")
_DETAIL_END = re.compile(r"^\s*2-2\s")
_COLUMNS = re.compile(r"\S(?:.*?\S)?(?=\s{2,}|$)")


def _read_detail_wildcards(reader: PdfReader, rules: list[FirewallRule]) -> tuple[int, int]:
    names = Counter(rule.name for rule in rules)
    by_name = {rule.name: rule for rule in rules if names[rule.name] == 1}
    active = False
    gathering = False
    previous = ""
    name = ""
    rows: list[str] = []
    matched = 0
    skipped = 0

    def finish() -> None:
        nonlocal matched, skipped
        rule = by_name.get(name)
        states = [
            match.groups()
            for line in rows
            if (match := re.match(r"^\s*(Enabled|Disabled)\s+(Allow|Deny|Denied|Proxy)\b", line))
        ]
        cells: dict[int, list[str]] = {}
        for line in rows:
            for match in _COLUMNS.finditer(line):
                if match.start() >= 20:
                    cells.setdefault(match.start(), []).append(match.group())
        if not rule or len(states) != 1 or len(cells) != 2:
            skipped += 1
            return
        status, action = states[0]
        action = "deny" if action.lower() == "denied" else action.lower()
        offsets = sorted(cells)
        paired_columns = any(
            {match.start() for match in _COLUMNS.finditer(line)}.issuperset(offsets)
            for line in rows
        )
        if (
            offsets[0] not in {24, 25}
            or not paired_columns
            or rule.enabled != (status == "Enabled")
            or rule.action != action
        ):
            skipped += 1
            return
        if any(value.casefold() == "any" for value in cells[offsets[0]]):
            rule.source_addresses = ["any"]
        if any(value.casefold() == "any" for value in cells[offsets[1]]):
            rule.destination_addresses = ["any"]
        matched += 1

    for page in reader.pages:
        for line in page.extract_text(extraction_mode="layout").splitlines():
            text = line.strip()
            if _DETAILS.search(line):
                active = True
                continue
            if active and _DETAIL_END.match(line):
                if gathering:
                    skipped += 1
                return matched, skipped
            if active and _DETAIL_HEADER.search(line):
                if gathering:
                    skipped += 1
                name = previous
                rows = []
                gathering = True
            elif active and gathering:
                if re.search(r"\bProtocol\s{2,}", line):
                    finish()
                    gathering = False
                elif text:
                    rows.append(line)
            if text:
                previous = text
    if gathering:
        skipped += 1
    return matched, skipped


def _policy_row(line: str) -> FirewallRule:
    columns = re.split(r"\s{2,}", line.strip())
    if (
        len(columns) < 6
        or not columns[0].isdigit()
        or columns[1] not in {"Enabled", "Disabled"}
        or columns[4] not in {"Enabled", "Disabled"}
        or columns[5] not in {"Enabled", "Disabled"}
    ):
        raise ValueError("unrecognised Firebox policy row")
    return FirewallRule(
        id=columns[0],
        name=columns[3],
        action="deny" if columns[2].lower() == "denied" else columns[2].lower(),
        enabled=columns[1] == "Enabled",
        logging="enable" if columns[4] == "Enabled" else "disable",
    )


class WatchGuardParser:
    """Parse supported policy fields in Firebox Configuration Report PDFs."""

    def parse(self, filepath: str) -> FirewallConfig:
        try:
            reader = PdfReader(Path(filepath))
            if reader.is_encrypted:
                raise ValueError("Encrypted Firebox PDF reports are not supported.")
            if (
                not reader.pages
                or "Firebox Configuration Report" not in reader.pages[0].extract_text()
            ):
                raise ValueError("The PDF is not a recognised Firebox Configuration Report.")

            config = FirewallConfig(vendor="WatchGuard")
            config.unavailable_inventory = {
                "interfaces",
                "zones",
                "address_objects",
                "object_groups",
                "virtual_ips",
                "vpn_tunnels",
                "enabled_vpns",
                "disabled_vpns",
                "administrator_accounts",
                "central_authentication_servers",
            }
            started = False
            finished = False
            malformed = 0
            for page in reader.pages:
                for line in page.extract_text(extraction_mode="layout").splitlines():
                    if not config.model:
                        match = re.match(r"\s*Model:\s*(.+?)\s*$", line)
                        if match:
                            config.model = match.group(1)
                    if _HEADER.search(line):
                        started = True
                        continue
                    if started and _DETAILS.search(line):
                        finished = True
                        break
                    if started and _ROW.match(line):
                        try:
                            config.rules.append(_policy_row(line))
                        except ValueError:
                            malformed += 1
                if finished:
                    break
        except PdfReadError as exc:
            raise ValueError(f"Unable to read PDF report: {exc}") from exc

        if not started:
            raise ValueError("The Firebox policy-summary table was not found in the PDF report.")
        if malformed:
            config.parse_warnings.append(f"Could not parse {malformed} Firebox policy table rows.")
        if not finished:
            config.parse_warnings.append(
                "The end of the Firebox policy-summary table was not found."
            )
        try:
            matched, skipped = _read_detail_wildcards(reader, config.rules)
        except PdfReadError as exc:
            raise ValueError(f"Unable to read PDF policy details: {exc}") from exc
        if not matched:
            config.unavailable_review_areas.add("Access and services")
        if matched < len(config.rules):
            config.parse_warnings.append(
                f"Literal Any endpoint checks could be applied to {matched} of "
                f"{len(config.rules)} policy detail tables."
            )
        if skipped:
            config.parse_warnings.append(
                f"Could not reliably match or parse {skipped} Firebox policy detail tables."
            )
        config.parse_warnings.append(
            "The Firebox PDF parser inventories policy order, names, state, action and logging "
            "and checks literal Any endpoints in unambiguous policy detail tables. Other "
            "addresses, services, interfaces and detailed settings are not parsed. "
            "Assessment-host matching is unavailable."
        )
        return config
