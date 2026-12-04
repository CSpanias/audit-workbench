from audit_workbench.engine import build_assessment
from audit_workbench.integrations.firewall_audit import FirewallAuditAdapter
from audit_workbench.packs import load_builtin_pack


def test_firewall_parser_findings_become_unknown_evidence_not_compliance(
    tmp_path,
) -> None:
    config = tmp_path / "minimal-fortigate.conf"
    config.write_text(
        "\n".join(
            [
                "config system interface",
                ' edit "wan1"',
                "  set ip 203.0.113.1 255.255.255.0",
                "  set allowaccess https ssh",
                "  set role wan",
                " next",
                "end",
                "config firewall policy",
                " edit 1",
                '  set name "unrestricted-test-policy"',
                '  set srcintf "wan1"',
                '  set dstintf "lan"',
                '  set srcaddr "all"',
                '  set dstaddr "all"',
                "  set action accept",
                '  set service "ALL"',
                '  set schedule "always"',
                " next",
                "end",
            ]
        ),
        encoding="utf-8",
    )
    pack = load_builtin_pack("firewall-configuration")
    adapter = FirewallAuditAdapter()

    adapter_result = adapter.collect_observations(config, pack, {})
    assessment = build_assessment(
        pack,
        {},
        adapter_result.observations,
        adapter_result.notes,
    )
    results = {item.control_id: item for item in assessment.controls}

    assert results["broad-allow-rule"].effective_status == "unknown"
    assert results["admin-services-on-wan"].effective_status == "unknown"
    assert results["admin-service-vip-policy"].effective_status == "not_assessed"
    assert "Detected firewall vendor: fortigate." in assessment.collection_notes
    assert all(
        item.effective_status != "compliant"
        for item in assessment.controls
    )
