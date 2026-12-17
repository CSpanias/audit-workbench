"""Command-line entry point."""

import argparse
import glob
import os
from datetime import timezone
from pathlib import Path

from rich.console import Console

from audit_workbench import __version__
from audit_workbench.adapters import find_configuration_adapter
from audit_workbench.engine import build_assessment, collect_context, run_manual_review
from audit_workbench.firewall.cli.audit import run_audit_workflow
from audit_workbench.firewall.cli.main import _assessment_ip
from audit_workbench.guided.cli import _run_pack
from audit_workbench.guided.engine import AssessmentError
from audit_workbench.guided.packs import PackLoadError as GuidedPackLoadError
from audit_workbench.guided.packs import load_builtin_pack as load_guided_pack
from audit_workbench.guided.sureformat import SureFormatExportError
from audit_workbench.guided.ui import emit
from audit_workbench.models import Assessment, AssessmentPack, ContextValue
from audit_workbench.packs import BUILTIN_PACKS, PackLoadError, load_builtin_pack
from audit_workbench.reporting import export_assessment

console = Console()
error_console = Console(stderr=True)
DEFAULT_OUTPUT_DIR = Path("audit-workbench-reports")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="audit-workbench",
        description="Run guided or configuration-driven security assessments.",
    )
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=DEFAULT_OUTPUT_DIR,
        help="Output directory for the interactive menu",
    )
    parser.add_argument(
        "--csacyber",
        action="store_true",
        help="Export mapped findings as CSA Cyber SureFormat XML in supported menu workflows",
    )
    commands = parser.add_subparsers(dest="command")
    commands.add_parser("packs", help="List built-in assessment packs")

    assess = commands.add_parser("assess", help="Run an assessment pack")
    assess.add_argument("pack_id", choices=BUILTIN_PACKS)
    assess.add_argument(
        "--method",
        choices=("interview", "ui-review", "configuration"),
        default="interview",
        help="Evidence collection method",
    )
    assess.add_argument(
        "--source",
        type=Path,
        help="Configuration file to pass to an installed parser adapter",
    )
    assess.add_argument(
        "--output-dir",
        type=Path,
        default=DEFAULT_OUTPUT_DIR,
        help="Parent directory for assessment reports",
    )
    return parser


def _path_completer(text: str, state: int) -> str | None:
    pattern = os.path.expanduser(text)
    matches = []
    for match in glob.glob(pattern + "*"):
        matches.append(match + os.sep if os.path.isdir(match) else match)
    return matches[state] if state < len(matches) else None


def _input_path(prompt: str) -> str:
    """Read a path with Tab completion where readline is available."""
    try:
        import readline
    except ImportError:
        return console.input(prompt)
    previous_completer = readline.get_completer()
    previous_delims = readline.get_completer_delims()
    readline.set_completer(_path_completer)
    readline.set_completer_delims(" \t\n;")
    readline.parse_and_bind("tab: complete")
    try:
        return console.input(prompt)
    finally:
        readline.set_completer(previous_completer)
        readline.set_completer_delims(previous_delims)


def _select(label: str, options: tuple[str, ...]) -> int:
    console.print(f"\n{label}")
    console.print()
    for index, option in enumerate(options, start=1):
        console.print(f"  {index}. {option}")
    console.print()
    while True:
        value = console.input("Select an option: ").strip()
        if value.isascii() and value.isdigit() and 1 <= int(value) <= len(options):
            return int(value) - 1
        console.print()
        console.print("Select a valid option number.", style="red")
        console.print()


def _run_menu(output_dir: Path, csacyber: bool) -> None:
    domain = _select("What would you like to assess?", ("Firewall", "VPN", "MDM", "VoIP"))
    if domain == 0:
        method = _select(
            "How would you like to assess it?",
            ("Guided review", "Configuration file"),
        )
        if method == 1:
            console.print("\nConfiguration file path", style="bold")
            console.print()
            source = _input_path("> ").strip().strip('"')
            if not source:
                raise ValueError("A configuration file path is required.")
            console.print(
                "\nAssessment host IP addresses to exclude "
                "(comma-separated, optional)",
                style="bold",
            )
            console.print()
            raw_ips = console.input("> ").strip()
            console.print()
            try:
                assessment_ips = [
                    _assessment_ip(address.strip())
                    for address in raw_ips.split(",")
                ] if raw_ips else []
            except argparse.ArgumentTypeError as error:
                raise ValueError(str(error)) from error
            run_audit_workflow(
                argparse.Namespace(
                    config=source,
                    output_dir=output_dir,
                    assessment_ip=assessment_ips,
                    csacyber=csacyber,
                )
            )
            return
    else:
        _select("How would you like to assess it?", ("Guided review",))

    evidence_source = _select(
        "How will you gather the evidence?",
        ("Client-reported (interview)", "Directly observed (UI review)"),
    )
    source_label = (
        "Client-reported (interview)"
        if evidence_source == 0
        else "Directly observed (UI review)"
    )

    if domain == 0:
        pack_id = "firewall-configuration"
    elif domain == 1:
        solution = _select(
            "Which VPN or remote-access solution?",
            ("Microsoft Always On VPN", "BeyondTrust PRA", "Barracuda VPN"),
        )
        if solution in (0, 1):
            solution_name = (
                "Microsoft Always On VPN" if solution == 0 else "BeyondTrust PRA"
            )
            console.print()
            _run_pack(
                load_guided_pack("remote-access"),
                output_dir,
                csacyber,
                source_label,
                {"remote_access_solution": solution_name},
            )
            return
        pack_id = "barracuda-remote-access"
    else:
        pack_id = "mdm" if domain == 2 else "voip"
        console.print()
        _run_pack(load_guided_pack(pack_id), output_dir, csacyber, source_label)
        return

    if csacyber:
        raise ValueError(f"SureFormat export is not available for {pack_id}.")
    pack = load_builtin_pack(pack_id)
    console.print()
    context = _collect_native_context(pack, configuration=False)
    assessment = run_manual_review(
        pack,
        context,
        "interview" if evidence_source == 0 else "ui_review",
    )
    _write_assessment(assessment, output_dir)


def _collect_native_context(
    pack: AssessmentPack, *, configuration: bool
) -> dict[str, ContextValue]:
    emit(f"{pack.title} (v{pack.version})", style="bold green")
    emit("")
    return collect_context(
        field
        for field in pack.context
        if configuration
        or pack.id != "firewall-configuration"
        or field.id != "assessment_ips"
    )


def _write_assessment(assessment: Assessment, output_dir: Path) -> None:
    timestamp = assessment.started_at.astimezone(timezone.utc).strftime(
        "%Y%m%dT%H%M%S"
    )
    report_dir = (
        output_dir
        / f"{assessment.pack_id}-{timestamp}-{assessment.id[:8]}"
    )
    json_path, html_path = export_assessment(assessment, report_dir)
    console.print(f"JSON: {json_path}", style="cyan")
    console.print(f"HTML: {html_path}", style="cyan")


def main(argv: list[str] | None = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        try:
            _run_menu(args.output_dir, args.csacyber)
        except (
            OSError,
            ValueError,
            PackLoadError,
            GuidedPackLoadError,
            AssessmentError,
            SureFormatExportError,
        ) as error:
            error_console.print(f"Assessment failed: {error}", style="red")
            raise SystemExit(2) from error
        except (EOFError, KeyboardInterrupt):
            console.print("\nAssessment cancelled.")
            raise SystemExit(130)
        return
    if args.csacyber:
        parser.error("--csacyber is only available through the interactive menu")
    if args.command == "packs":
        for pack_id in BUILTIN_PACKS:
            console.print(pack_id)
        return

    if args.method == "configuration" and args.source is None:
        parser.error("--source is required for configuration reviews")
    if args.method != "configuration" and args.source is not None:
        parser.error("--source can only be used with --method configuration")

    try:
        pack = load_builtin_pack(args.pack_id)
        context = _collect_native_context(
            pack, configuration=args.method == "configuration"
        )
        if args.method == "configuration":
            adapter = find_configuration_adapter(args.source.expanduser())
            adapter_result = adapter.collect_observations(
                args.source.expanduser(),
                pack,
                context,
            )
            assessment = build_assessment(
                pack,
                context,
                adapter_result.observations,
                adapter_result.notes,
            )
            console.print(f"Configuration adapter: {adapter.name}")
        else:
            method = "ui_review" if args.method == "ui-review" else "interview"
            assessment = run_manual_review(pack, context, method)

        timestamp = assessment.started_at.astimezone(timezone.utc).strftime(
            "%Y%m%dT%H%M%S"
        )
        report_dir = (
            args.output_dir
            / f"{pack.id}-{timestamp}-{assessment.id[:8]}"
        )
        json_path, html_path = export_assessment(assessment, report_dir)
    except (OSError, PackLoadError, ValueError) as error:
        error_console.print(f"Assessment failed: {error}", style="red")
        raise SystemExit(2) from error

    console.print(f"JSON: {json_path}", style="cyan")
    console.print(f"HTML: {html_path}", style="cyan")


if __name__ == "__main__":
    main()
