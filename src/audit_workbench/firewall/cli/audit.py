"""Orchestrate firewall configuration parsing, checks, and report exports."""

from argparse import Namespace
from datetime import datetime, timezone
from pathlib import Path

from rich.progress import (
    BarColumn,
    Progress,
    SpinnerColumn,
    TaskProgressColumn,
    TextColumn,
    TimeElapsedColumn,
)
from rich.text import Text

from audit_workbench.firewall.analysis.cisco_checks import run_cisco_checks
from audit_workbench.firewall.analysis.barracuda_checks import run_barracuda_checks
from audit_workbench.firewall.analysis.watchguard_checks import run_watchguard_checks
from audit_workbench.firewall.analysis.fortigate_checks import run_fortigate_checks
from audit_workbench.firewall.common.console import console, success, warn
from audit_workbench.firewall.common.validation import validate_configuration_file
from audit_workbench.firewall.common.vendor_detection import VendorDetector
from audit_workbench.firewall.parsers.factory import ParserFactory
from audit_workbench.firewall.reporting.findings import build_report, export_json
from audit_workbench.firewall.reporting.html import export_html
from audit_workbench.firewall.reporting.sureformat import export_sureformat


def run_audit_workflow(args: Namespace) -> None:
    """Execute the audit workflow and write structured and HTML reports."""
    config_path = Path(args.config).expanduser()
    output_dir = Path(args.output_dir).expanduser()
    valid, message = validate_configuration_file(str(config_path))
    if not valid:
        raise ValueError(message)

    report_paths: list[Path] = []
    with Progress(
        SpinnerColumn(),
        TextColumn("{task.description}"),
        BarColumn(),
        TaskProgressColumn(),
        TimeElapsedColumn(),
        console=console,
        transient=True,
        disable=not console.is_terminal,
    ) as progress:
        task = progress.add_task("Validating configuration", total=5)
        progress.advance(task)

        progress.update(task, description="Detecting firewall vendor")
        vendor = VendorDetector.detect(str(config_path))
        parser = ParserFactory.get_parser(vendor)
        progress.advance(task)

        progress.update(task, description=f"Parsing {vendor} configuration")
        config = parser.parse(str(config_path))
        progress.advance(task)

        progress.update(task, description="Running security checks")
        if vendor == "fortigate":
            findings = run_fortigate_checks(config, args.assessment_ip)
        elif vendor == "cisco":
            findings = run_cisco_checks(config, args.assessment_ip)
        elif vendor == "watchguard":
            findings = run_watchguard_checks(config, args.assessment_ip)
        elif vendor == "barracuda":
            findings = run_barracuda_checks(config)
        else:
            raise ValueError(f"No analysis workflow is available for detected vendor: {vendor}.")
        progress.advance(task)

        progress.update(task, description="Building and writing reports")
        report = build_report(config, findings, config_path.name, args.assessment_ip)

        output_dir.mkdir(parents=True, exist_ok=True)
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        report_stem = f"{config_path.stem}-{timestamp}"
        if not args.csacyber:
            report_paths.append(export_json(report, output_dir / f"{report_stem}.json"))
        report_paths.append(export_html(report, output_dir / f"{report_stem}.html"))
        if args.csacyber:
            xml_path, exported, unmapped = export_sureformat(
                report, output_dir / f"{report_stem}.xml"
            )
            report_paths.append(xml_path)
            if unmapped:
                warn(
                    f"{unmapped} finding(s) have no CSA Cyber SureFormat mapping and were "
                    "not included as separate XML items."
                )
            success(f"Exported {exported} CSA Cyber item(s), including the firewall review.")
        progress.advance(task)

    console.print()
    if config.checks_supported:
        console.print(Text("[Findings]", style="bold cyan"))
        console.print()
        for finding in findings:
            line = Text()
            severity_style = {
                "critical": "bold red",
                "high": "red",
                "medium": "yellow",
                "low": "blue",
                "info": "dim",
            }.get(finding.severity.lower(), "white")
            line.append("[-] ", style=severity_style)
            line.append(f"{finding.severity.upper():<8}", style=severity_style)
            line.append(f" {finding.title}")
            console.print(line)
        if not findings:
            console.print(Text("[+] No findings identified by the supported checks.", style="green"))
        console.print()
    if args.assessment_ip:
        context = report["assessment_context"]
        if not context["addresses_available"]:
            warn("Assessment IP matching is unavailable because rule addresses were not parsed.")
    if config.checks_supported:
        success(f"Assessment complete: {len(findings)} finding(s) identified.")
    else:
        warn("Policy inventory complete; no automated security checks were run.")
    for path in report_paths:
        console.print(Text(f"Report written: {path}", style="green"))
