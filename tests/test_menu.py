import json
import subprocess
import sys
from io import StringIO
from xml.etree import ElementTree

import pytest

from audit_workbench import cli
from audit_workbench.guided.engine import build_results
from audit_workbench.guided.packs import load_builtin_pack


def _inputs(monkeypatch, values):
    answers = iter(values)
    monkeypatch.setattr(cli.console, "input", lambda _prompt: next(answers))


@pytest.mark.parametrize(
    ("choices", "pack_id", "source", "initial_context"),
    [
        (["3", "1", "1"], "mdm", "Client-reported (interview)", None),
        (["4", "1", "2"], "voip", "Directly observed (UI review)", None),
        (
            ["2", "1", "2", "1"],
            "remote-access",
            "Directly observed (UI review)",
            {"remote_access_solution": "Microsoft Always On VPN"},
        ),
        (
            ["2", "1", "1", "2"],
            "remote-access",
            "Client-reported (interview)",
            {"remote_access_solution": "BeyondTrust PRA"},
        ),
    ],
)
def test_menu_routes_migrated_guided_reviews(
    monkeypatch, choices, pack_id, source, initial_context
):
    _inputs(monkeypatch, choices)
    calls = []
    monkeypatch.setattr(cli, "_run_pack", lambda *args: calls.append(args))

    cli.main([])

    assert len(calls) == 1
    assert calls[0][0].id == pack_id
    assert calls[0][3] == source
    assert (calls[0][4] if len(calls[0]) > 4 else None) == initial_context


def test_menu_runs_full_firewall_configuration_workflow(monkeypatch, tmp_path):
    source = tmp_path / "firewall.conf"
    source.write_text(
        'config system interface\n'
        ' edit "wan1"\n'
        '  set role wan\n'
        '  set allowaccess https\n'
        ' next\n'
        'end\n'
        'config firewall policy\n'
        ' edit 1\n'
        '  set srcaddr "all"\n'
        '  set dstaddr "all"\n'
        '  set action accept\n'
        '  set service "ALL"\n'
        ' next\n'
        'end\n',
        encoding="utf-8",
    )
    output = tmp_path / "output"
    monkeypatch.setattr(cli, "DEFAULT_OUTPUT_DIR", output)
    _inputs(monkeypatch, ["1", "2", str(source), ""])

    cli.main([])

    json_paths = list(output.glob("*.json"))
    assert len(json_paths) == 1
    report = json.loads(json_paths[0].read_text(encoding="utf-8"))
    assert report["findings"]
    assert len(list(output.glob("*.html"))) == 1


def test_csacyber_menu_exports_mapped_firewall_xml(tmp_path):
    source = tmp_path / "firewall.conf"
    source.write_text(
        'config system interface\nend\n'
        'config firewall policy\n edit 1\n'
        '  set srcaddr "all"\n  set dstaddr "all"\n'
        '  set action accept\n  set service "ALL"\n next\nend\n',
        encoding="utf-8",
    )
    output = tmp_path / "output"
    subprocess.run(
        [
            sys.executable, "-m", "audit_workbench.cli", "--csacyber",
            "--output-dir", str(output),
        ],
        input=f"1\n2\n{source}\n\n",
        text=True,
        capture_output=True,
        check=True,
    )

    xml_path = next(output.glob("*.xml"))
    ids = {node.get("id") for node in ElementTree.parse(xml_path).iter("vulnerability")}
    assert {"SC-3393", "SC-1831"}.issubset(ids)
    assert len(list(output.glob("*.html"))) == 1
    assert not list(output.glob("*.json"))


def test_csacyber_flag_is_discoverable_and_not_ignored_by_direct_commands(capsys):
    assert "--csacyber" in cli.build_parser().format_help()
    with pytest.raises(SystemExit) as error:
        cli.main(["--csacyber", "assess", "firewall-configuration"])
    assert error.value.code == 2
    assert "only available through the interactive menu" in capsys.readouterr().err


def test_csacyber_flag_is_passed_to_guided_reviews(monkeypatch):
    _inputs(monkeypatch, ["4", "1", "1"])
    calls = []
    monkeypatch.setattr(cli, "_run_pack", lambda *args: calls.append(args))

    cli.main(["--csacyber"])

    assert calls[0][0].id == "voip"
    assert calls[0][2] is True


def test_guided_result_retains_source_in_json_and_html(monkeypatch, tmp_path):
    from audit_workbench.guided import cli as guided_cli

    pack = load_builtin_pack("mdm")
    results = build_results(pack, {"client_name": "Example"}, {}, [])
    monkeypatch.setattr(guided_cli, "run_interview", lambda _pack: results)

    guided_cli._run_pack(pack, tmp_path, False, "Directly observed (UI review)")

    report_dir = next(tmp_path.iterdir())
    result_path = next(report_dir.glob("*-findings.json"))
    report = json.loads(result_path.read_text(encoding="utf-8"))
    assert report["context"]["evidence_source"] == "Directly observed (UI review)"
    assert "Directly observed (UI review)" in next(
        report_dir.glob("*-report.html")
    ).read_text(encoding="utf-8")


def test_menu_reprompts_on_invalid_choice(monkeypatch):
    _inputs(monkeypatch, ["bad", "0", "2"])

    assert cli._select("Choice", ("First", "Second")) == 1


def test_menu_spaces_options_from_heading_and_prompt(monkeypatch):
    output = StringIO()
    console = cli.Console(file=output)
    monkeypatch.setattr(cli, "console", console)

    def select_first(prompt):
        console.print(prompt, end="")
        return "1"

    monkeypatch.setattr(console, "input", select_first)

    assert cli._select("Choice", ("First", "Second")) == 0
    assert output.getvalue() == (
        "\nChoice\n\n  1. First\n  2. Second\n\nSelect an option: "
    )


def test_menu_reports_invalid_configuration_path(monkeypatch, capsys):
    _inputs(monkeypatch, ["1", "2", "", ""])

    with pytest.raises(SystemExit) as error:
        cli.main([])

    assert error.value.code == 2
    assert "configuration file path is required" in capsys.readouterr().err


def test_barracuda_menu_run_produces_a_report(tmp_path):
    output = tmp_path / "output"
    answers = [
        "2", "1", "2", "3",
        "Example", "CloudGen Firewall", "", "", "",
    ]
    for _ in range(8):
        answers.extend(["5", ""])

    completed = subprocess.run(
        [
            sys.executable,
            "-m",
            "audit_workbench.cli",
            "--output-dir",
            str(output),
        ],
        input="\n".join(answers) + "\n",
        text=True,
        capture_output=True,
        check=True,
    )

    result_path = next(output.iterdir()) / "barracuda-remote-access-results.json"
    result = json.loads(result_path.read_text(encoding="utf-8"))
    assert len(result["controls"]) == 8
    assert all(
        control["observations"][0]["method"] == "ui_review"
        for control in result["controls"]
    )
    assert "HTML:" in completed.stdout
    assert "[CONTEXT 1/5]\n\nOrganization or tenant name\n\n" in completed.stdout
    assert "Progress:" in completed.stdout
    assert "\n\nEvidence:" in completed.stdout
    assert "\n\nExpected:" in completed.stdout


def test_firewall_guided_review_uses_compact_spaced_layout(tmp_path):
    output = tmp_path / "output"
    answers = ["1", "1", "1", "Example"]
    for _ in range(9):
        answers.extend(["5", ""])

    completed = subprocess.run(
        [sys.executable, "-m", "audit_workbench.cli", "--output-dir", str(output)],
        input="\n".join(answers) + "\n",
        text=True,
        capture_output=True,
        check=True,
    )

    assert "[CONTEXT 1/1]\n\nOrganization or tenant name\n\n" in completed.stdout
    assert "Assessment host IP addresses to exclude" not in completed.stdout
    assert "Progress:" in completed.stdout
    assert "\n\nEvidence:" in completed.stdout
    assert "\n\nExpected:" in completed.stdout


def test_firewall_config_terminal_shows_findings_not_inventory(tmp_path):
    source = tmp_path / "firewall.conf"
    source.write_text(
        'config system global\n set hostname "edge-fw"\nend\n'
        'config system interface\n edit "wan1"\n'
        '  set role wan\n  set allowaccess https\n next\nend\n'
        'config firewall policy\n edit 1\n  set srcaddr "all"\n'
        '  set dstaddr "all"\n  set action accept\n'
        '  set service "ALL"\n next\nend\n',
        encoding="utf-8",
    )
    output = tmp_path / "output"

    completed = subprocess.run(
        [sys.executable, "-m", "audit_workbench.cli", "--output-dir", str(output)],
        input=f"1\n2\n{source}\n192.0.2.1\n",
        text=True,
        capture_output=True,
        check=True,
    )

    report = json.loads(next(output.glob("*.json")).read_text(encoding="utf-8"))
    assert "[Findings]" in completed.stdout
    assert report["findings"][0]["title"] in completed.stdout
    assert "Configuration Summary" not in completed.stdout
    assert "Assessment host exclusions:" not in completed.stdout
    assert report["device"]["hostname"] == "edge-fw"
    assert "interfaces" in report["network_architecture"]
    assert report["assessment_context"]["addresses"] == ["192.0.2.1"]
