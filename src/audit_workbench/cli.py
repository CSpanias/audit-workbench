"""Command-line entry point."""

import argparse
from datetime import timezone
from pathlib import Path

from rich.console import Console

from audit_workbench import __version__
from audit_workbench.adapters import find_configuration_adapter
from audit_workbench.engine import build_assessment, collect_context, run_manual_review
from audit_workbench.packs import BUILTIN_PACKS, PackLoadError, load_builtin_pack
from audit_workbench.reporting import export_assessment

console = Console()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="audit-workbench",
        description="Run guided or configuration-driven security assessments.",
    )
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True)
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
        default=Path("audit-workbench-reports"),
        help="Parent directory for assessment reports",
    )
    return parser


def main(argv: list[str] | None = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)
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
        context = collect_context(pack.context)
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
        console.print(f"Assessment failed: {error}", style="red", stderr=True)
        raise SystemExit(2) from error

    console.print(f"JSON: {json_path}", style="cyan")
    console.print(f"HTML: {html_path}", style="cyan")


if __name__ == "__main__":
    main()
