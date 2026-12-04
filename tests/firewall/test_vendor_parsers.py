"""Regression tests for Cisco ACLs and Firebox PDF policy inventory."""

import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from audit_workbench.firewall.analysis.cisco_checks import run_cisco_checks
from audit_workbench.firewall.analysis.services import service_matches
from audit_workbench.firewall.analysis.watchguard_checks import run_watchguard_checks
from audit_workbench.firewall.common.vendor_detection import VendorDetector
from audit_workbench.firewall.parsers.cisco import CiscoParser
from audit_workbench.firewall.parsers.watchguard import WatchGuardParser
from audit_workbench.firewall.reporting.findings import build_report
from audit_workbench.firewall.reporting.html import render_html
from audit_workbench.firewall.reporting.sureformat import export_sureformat

ROOT = Path(__file__).resolve().parents[2]

CISCO_CONFIG = (
    """\
NGFW Version 7.4.0
hostname fw-example
interface GigabitEthernet0/0
 nameif outside
 ip address 192.0.2.1 255.255.255.0
!
object network server
 host 10.1.1.1
object-group network targets
 network-object object server
object-group interface TRUST security-zone
 interface-object interface-name inside
object-group service legacy tcp
 port-object eq www
object-group service mixed
 group-object legacy
 service-object udp destination eq ntp
"""
    + (
        "access-list EDGE advanced permit tcp object-group-ifc UNTRUST any object-group-ifc TRUST "
        "object-group targets object-group mixed rule-id 42\n"
    )
    + """\
access-list EDGE extended permit ip any4 any4
access-list EDGE extended permit ip any4 any6
access-list UNUSED extended permit ip any any
access-list EDGE extended deny ip any any
access-group EDGE global
username admin password never-export-this-secret
"""
)


class CiscoParserTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(dir=ROOT / "tests")
        self.path = Path(self.temp.name) / "cisco.conf"
        self.path.write_text(CISCO_CONFIG, encoding="utf-8")

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_extracts_ftd_zones_services_acls_and_bindings(self) -> None:
        self.assertEqual(VendorDetector.detect(str(self.path)), "cisco")
        config = CiscoParser().parse(str(self.path))
        self.assertEqual(config.hostname, "fw-example")
        self.assertEqual(config.version, "7.4.0")
        self.assertEqual(config.zones, {"TRUST": ["inside"]})
        self.assertEqual(config.address_groups["targets"], ["server"])
        self.assertEqual(config.service_groups["mixed"], ["legacy", "mixed#ports"])
        self.assertEqual(len(config.rules), 5)
        first = config.rules[0]
        self.assertEqual(first.source_zones, ["UNTRUST"])
        self.assertEqual(first.destination_zones, ["TRUST"])
        self.assertEqual(first.destination_addresses, ["targets"])
        self.assertEqual(first.services, ["mixed"])
        self.assertEqual(first.metadata["rule_id"], "42")
        self.assertEqual(first.metadata["bindings"], ["global"])

        findings = run_cisco_checks(config)
        broad = [finding for finding in findings if finding.id == "broad-allow-rule"]
        self.assertEqual(len(broad), 1)
        self.assertIn("EDGE", broad[0].affected_objects[0])
        legacy = next(finding for finding in findings if finding.id == "legacy-service-policy")
        self.assertTrue(any("rule-id 42" in item for item in legacy.affected_objects))
        self.assertNotIn(
            "never-export-this-secret", render_html(build_report(config, findings, "cisco.conf"))
        )

    def test_unsupported_acl_is_reported_instead_of_silently_discarded(self) -> None:
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write("access-list EDGE extended permit ip unsupported-address any\n")
        config = CiscoParser().parse(str(self.path))
        self.assertTrue(
            any("Could not parse 1 ACL entries" in warning for warning in config.parse_warnings)
        )

    def test_tcp_udp_service_group_preserves_both_protocols(self) -> None:
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(
                "object-group service shared-ports tcp-udp\n"
                " port-object eq 1433\n"
                " port-object range 8000 8002\n"
            )
        config = CiscoParser().parse(str(self.path))
        self.assertEqual(
            config.service_definitions["shared-ports"],
            {
                "tcp-portrange": ["1433", "8000-8002"],
                "udp-portrange": ["1433", "8000-8002"],
            },
        )
        self.assertTrue(service_matches("shared-ports", config, set(), {8001}, protocols={"tcp"}))
        self.assertTrue(service_matches("shared-ports", config, set(), {8001}, protocols={"udp"}))
        self.assertFalse(service_matches("shared-ports", config, set(), {8001}, protocols={"sctp"}))
        self.assertFalse(any("shared-ports" in warning for warning in config.parse_warnings))

    def test_cisco_model_remains_in_the_configuration_overview(self) -> None:
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write("Cisco Firepower 1010 Threat Defense\n")
        config = CiscoParser().parse(str(self.path))
        report = build_report(config, [], self.path.name)
        self.assertEqual(config.model, "Cisco Firepower 1010 Threat Defense")
        self.assertIn(
            "| Model | Cisco Firepower 1010 Threat Defense |", report["technical_commentary"]
        )
        self.assertNotIn("`fw-example` (Cisco)", report["technical_commentary"])

    def test_assessment_ip_resolves_nested_cisco_address_objects(self) -> None:
        config = CiscoParser().parse(str(self.path))
        findings = run_cisco_checks(config, ["10.1.1.1"])
        report = build_report(config, findings, self.path.name, ["10.1.1.1"])
        matches = report["assessment_context"]["matches"]
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["rule_type"], "ACL entry")
        self.assertEqual(matches[0]["direction"], "Destination")
        self.assertEqual(matches[0]["reference"], "targets")
        unannotated = build_report(config, run_cisco_checks(config), self.path.name)
        self.assertNotIn("assessment_context", unannotated)
        self.assertIn("legacy-service-policy", [item["id"] for item in unannotated["findings"]])
        legacy = next(item for item in findings if item.id == "legacy-service-policy")
        self.assertNotIn(f"Rule {config.rules[0].id}", legacy.affected_objects)
        self.assertEqual(
            report["assessment_context"]["excluded_rules"][0]["rule_type"], "ACL entry"
        )

    def test_temporary_access_only_flags_enabled_bound_cisco_entries(self) -> None:
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(
                "object-group network shared-test-hosts\n"
                " network-object host 10.1.1.1\n"
                " network-object host 10.1.1.2\n"
                "access-list EDGE extended permit ip host 10.1.1.1 any\n"
                "access-list EDGE extended permit ip object-group shared-test-hosts any\n"
                "access-list UNUSED extended permit ip host 10.1.1.1 any\n"
                "access-list EDGE extended deny ip host 10.1.1.1 any\n"
            )
        config = CiscoParser().parse(str(self.path))
        findings = run_cisco_checks(config, ["10.1.1.1"])
        temporary = next(item for item in findings if item.id == "temporary-access-review")
        self.assertEqual(len(temporary.affected_objects), 3)
        self.assertTrue(all("EDGE" in rule for rule in temporary.affected_objects))
        self.assertEqual(len(temporary.data["rules"]), 3)

    def test_ftd_policy_names_are_grouped_and_testing_rules_remain_visible(self) -> None:
        self.path.write_text(
            """\
NGFW Version 7.4.0
object-group service broad
 service-object ip
access-list EDGE remark rule-id 42: ACCESS POLICY: Example
access-list EDGE remark rule-id 42: L5 RULE: Pen_Test_Policy
access-list EDGE advanced permit object-group broad ifc inside host 192.0.2.10 ifc outside any rule-id 42
access-list EDGE advanced permit object-group broad ifc inside host 192.0.2.10 ifc outside2 any rule-id 42
access-group EDGE global
""",
            encoding="utf-8",
        )
        config = CiscoParser().parse(str(self.path))
        self.assertEqual([rule.name for rule in config.rules], ["Pen_Test_Policy"] * 2)
        findings = run_cisco_checks(config)
        legacy = next(f for f in findings if f.id == "legacy-service-policy")
        self.assertEqual(len(legacy.affected_objects), 1)
        self.assertEqual(len(legacy.data["rules"]), 1)
        evidence = legacy.data["rules"][0]
        self.assertEqual(len(evidence["interface_paths"]), 2)
        self.assertEqual(evidence["resolved_services"], ["IP (all protocols)"])
        self.assertIn(
            r"Pen\_Test\_Policy",
            build_report(config, findings, "cisco.conf")["technical_commentary"],
        )
        excluded_findings = run_cisco_checks(config, ["192.0.2.10"])
        self.assertNotIn("legacy-service-policy", [f.id for f in excluded_findings])
        temporary = next(f for f in excluded_findings if f.id == "temporary-access-review")
        self.assertEqual(len(temporary.data["rules"]), 2)

    def test_cisco_review_indicators_use_explicit_evidence(self) -> None:
        self.path.write_text(
            """\
NGFW Version 7.4.0
object-group service broad
 service-object ip
object-group service admin
 service-object tcp destination eq 22
object-group service vpn
 service-object udp destination eq 1194
object network external-host
 host 8.8.8.8
group-policy Remote attributes
 split-tunnel-policy tunnelspecified
 split-tunnel-network-list value REMOTE-SPLIT
access-list REMOTE-SPLIT extended permit ip host 10.1.1.1 any
access-list EDGE remark rule-id 1: L5 RULE: Open-VPN
access-list EDGE advanced permit object-group vpn ifc outside any ifc inside host 10.1.1.1 rule-id 1
access-list EDGE remark rule-id 2: L5 RULE: Admin
access-list EDGE advanced permit object-group admin ifc outside object external-host ifc inside host 10.1.1.2 rule-id 2
access-list EDGE remark rule-id 3: L5 RULE: Trust internal
access-list EDGE advanced trust object-group broad ifc inside host 10.1.1.3 ifc inside host 10.1.1.4 rule-id 3
access-group EDGE global
""",
            encoding="utf-8",
        )
        config = CiscoParser().parse(str(self.path))
        findings = run_cisco_checks(config)
        by_id = {finding.id: finding for finding in findings}
        self.assertIn("cisco-trust-review", by_id)
        self.assertIn("cisco-external-admin-review", by_id)
        self.assertIn("cisco-vpn-rule-review", by_id)
        self.assertIn("cisco-split-tunnel-review", by_id)
        self.assertIn("Remote", str(by_id["cisco-split-tunnel-review"].data))
        self.assertEqual(
            by_id["cisco-external-admin-review"].data["rules"][0]["resolved_services"],
            ["TCP/22"],
        )
        report = build_report(config, findings, "cisco.conf")
        self.assertIsNone(report["inventory"]["vpn_tunnels"])
        self.assertIsNone(report["administration"]["administrator_accounts"])
        self.assertIsNone(report["remote_access"]["ipsec_vpns"])
        self.assertEqual(report["remote_access"]["split_tunnel_policies"][0]["policy"], "Remote")
        _, _, unmapped = export_sureformat(report, Path(self.temp.name) / "report.xml")
        self.assertEqual(unmapped, 4)

    def test_exact_allow_before_deny_is_only_a_potential_order_conflict(self) -> None:
        self.path.write_text(
            """\
NGFW Version 7.4.0
object-group service broad
 service-object ip
access-list EDGE remark rule-id 1: L5 RULE: Allow
access-list EDGE advanced permit object-group broad ifc inside host 10.1.1.1 ifc outside any rule-id 1
access-list EDGE remark rule-id 2: L5 RULE: Deny
access-list EDGE advanced deny object-group broad ifc inside host 10.1.1.1 ifc outside any rule-id 2
access-list EDGE remark rule-id 3: L5 RULE: Unrelated deny
access-list EDGE advanced deny object-group broad ifc inside host 10.1.1.2 ifc outside any rule-id 3
access-group EDGE global
""",
            encoding="utf-8",
        )
        config = CiscoParser().parse(str(self.path))
        finding = next(f for f in run_cisco_checks(config) if f.id == "cisco-order-review")
        self.assertEqual(len(finding.affected_objects), 2)
        self.assertIn("Earlier Allow", str(finding.data))
        config.rules[0].metadata["conditional"] = True
        self.assertNotIn("cisco-order-review", [f.id for f in run_cisco_checks(config)])

    def test_order_check_skips_unmodelled_qualifiers_and_explicit_acl_lines(self) -> None:
        for earlier in (
            "access-list EDGE advanced permit ip ifc inside host 10.1.1.1 "
            "ifc outside any fragments rule-id 1",
            "access-list EDGE line 20 advanced permit ip ifc inside host 10.1.1.1 "
            "ifc outside any rule-id 1",
            "access-list EDGE advanced permit ip ifc inside host 10.1.1.1 eq 80 "
            "ifc outside any rule-id 1",
        ):
            with self.subTest(earlier=earlier):
                self.path.write_text(
                    "NGFW Version 7.4.0\n"
                    + earlier
                    + "\naccess-list EDGE advanced deny ip ifc inside host 10.1.1.1 "
                    "ifc outside any rule-id 2\naccess-group EDGE global\n",
                    encoding="utf-8",
                )
                config = CiscoParser().parse(str(self.path))
                self.assertEqual(len(config.rules), 2)
                self.assertNotIn("cisco-order-review", [f.id for f in run_cisco_checks(config)])

    def test_ambiguous_ftd_policy_names_are_not_assigned(self) -> None:
        self.path.write_text(
            "NGFW Version 7.4.0\n"
            "access-list EDGE remark rule-id 1: L5 RULE: First\n"
            "access-list EDGE remark rule-id 1: L5 RULE: Second\n"
            "access-list EDGE advanced trust ip any any rule-id 1\n"
            "access-group EDGE global\n",
            encoding="utf-8",
        )
        config = CiscoParser().parse(str(self.path))
        self.assertEqual(config.rules[0].name, "EDGE")
        self.assertTrue(any("Conflicting policy names" in item for item in config.parse_warnings))
        finding = next(f for f in run_cisco_checks(config) if f.id == "cisco-trust-review")
        self.assertNotIn("First", str(finding.data))
        self.assertNotIn("Second", str(finding.data))

    def test_tcp_only_service_group_does_not_become_all_ip(self) -> None:
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write("object-group service tcp-only\n service-object tcp\n")
        config = CiscoParser().parse(str(self.path))
        self.assertFalse(service_matches("tcp-only", config, {"all"}, set()))
        self.assertTrue(service_matches("tcp-only", config, set(), {80}, protocols={"tcp"}))
        self.assertFalse(service_matches("tcp-only", config, set(), {80}, protocols={"udp"}))

    def test_logging_check_only_flags_enabled_bound_explicitly_disabled_entries(self) -> None:
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(
                "access-list EDGE extended permit ip host 10.1.1.5 any log disable\n"
                "access-list EDGE extended deny ip host 10.1.1.6 any log disable inactive\n"
                "access-list UNUSED extended permit ip host 10.1.1.7 any log disable\n"
            )
        config = CiscoParser().parse(str(self.path))
        finding = next(f for f in run_cisco_checks(config) if f.id == "policy-logging-gap")
        self.assertEqual(len(finding.affected_objects), 1)
        self.assertIn("EDGE", finding.affected_objects[0])

    def test_unbound_acl_coverage_is_not_reported_as_assessed(self) -> None:
        self.path.write_text(
            "NGFW Version 7.4.0\naccess-list UNUSED extended permit ip any any\n",
            encoding="utf-8",
        )
        config = CiscoParser().parse(str(self.path))
        report = build_report(config, run_cisco_checks(config), "cisco.conf")
        access = next(item for item in report["review_coverage"] if item["area"] == "Access and services")
        self.assertEqual(access["status"], "Not assessed")


class _Page:
    def __init__(self, text: str, layout: str) -> None:
        self.text = text
        self.layout = layout

    def extract_text(self, extraction_mode: str | None = None) -> str:
        return self.layout if extraction_mode == "layout" else self.text


class WatchGuardParserTests(unittest.TestCase):
    def test_policy_inventory_stops_at_details_and_reports_limitations(self) -> None:
        page = _Page(
            "Firebox Configuration Report",
            """\
Model: Firebox Example
Order  Status  Action  Policy Name  Log  Alarm
1  Enabled  Allow  Web Access  Enabled  Disabled  Any
2  Disabled  Deny  Retired Rule  Disabled  Disabled  Any
Firewall Policies Details
3  Enabled  Allow  Not A Summary Row  Enabled  Disabled
""",
        )
        reader = SimpleNamespace(is_encrypted=False, pages=[page])
        with patch("audit_workbench.firewall.parsers.watchguard.PdfReader", return_value=reader):
            config = WatchGuardParser().parse("report.pdf")
        self.assertEqual(config.model, "Firebox Example")
        report = build_report(config, [], "report.pdf")
        self.assertIn("| Model | Firebox Example |", report["technical_commentary"])
        report_with_context = build_report(config, [], "report.pdf", ["192.0.2.1"])
        self.assertIn(
            "dedicated rules could not be evaluated for exclusion",
            report_with_context["technical_commentary"],
        )
        self.assertEqual(
            [(r.id, r.name, r.enabled) for r in config.rules],
            [
                ("1", "Web Access", True),
                ("2", "Retired Rule", False),
            ],
        )
        self.assertEqual(config.rules[0].logging, "enable")
        self.assertTrue(any("Assessment-host matching is unavailable" in item for item in config.parse_warnings))

    def test_summary_checks_and_coverage_do_not_claim_unparsed_controls(self) -> None:
        page = _Page(
            "Firebox Configuration Report",
            "Order  Status  Action  Policy Name  Log  Alarm\n"
            "1  Enabled  Allow  Pen Test  Disabled  Disabled\n"
            "2  Disabled  Allow  Old Test  Disabled  Disabled\n"
            "3  Enabled  Proxy  Web  Disabled  Disabled\n"
            "4  Enabled  Denied  Blocked  Disabled  Disabled\n"
            "Firewall Policies Details\n",
        )
        with patch(
            "audit_workbench.firewall.parsers.watchguard.PdfReader",
            return_value=SimpleNamespace(is_encrypted=False, pages=[page]),
        ):
            config = WatchGuardParser().parse("report.pdf")
        findings = run_watchguard_checks(config, ["192.0.2.1"])
        self.assertEqual({f.id for f in findings}, {"policy-logging-gap", "temporary-access-review"})
        logging = next(f for f in findings if f.id == "policy-logging-gap")
        temporary = next(f for f in findings if f.id == "temporary-access-review")
        self.assertEqual(logging.affected_objects, ["Policy 1", "Policy 3", "Policy 4"])
        self.assertEqual(temporary.affected_objects, ["Policy 1"])
        report = build_report(config, findings, "report.pdf", ["192.0.2.1"])
        access = next(item for item in report["review_coverage"] if item["area"] == "Access and services")
        self.assertEqual(access["status"], "Not assessed")
        self.assertIn("Automated check coverage", report["technical_commentary"])
        self.assertFalse(report["assessment_context"]["addresses_available"])

    def test_literal_any_endpoints_require_matching_unambiguous_details(self) -> None:
        page = _Page(
            "Firebox Configuration Report",
            "Order  Status  Action  Policy Name  Log  Alarm\n"
            "1  Enabled  Allow  Broad  Enabled  Disabled\n"
            "2  Enabled  Allow  Ambiguous  Enabled  Disabled\n"
            "Firewall Policies Details\n"
            "Broad\nStatus      Action            From                To\n"
            "Enabled     Allow       Any                 Any\n"
            "                         Protocol        TCP\n"
            "Ambiguous\nStatus      Action            From                To\n"
            "Enabled     Allow       Any       Extra     Any\n"
            "                         Protocol        TCP\n"
            "2-2  Other section\n",
        )
        with patch(
            "audit_workbench.firewall.parsers.watchguard.PdfReader",
            return_value=SimpleNamespace(is_encrypted=False, pages=[page]),
        ):
            config = WatchGuardParser().parse("report.pdf")
        broad = [f for f in run_watchguard_checks(config) if f.id == "broad-allow-rule"]
        self.assertEqual([f.affected_objects for f in broad], [["Rule 1"]])
        self.assertEqual(config.rules[1].source_addresses, [])
        self.assertTrue(any("1 Firebox policy detail tables" in w for w in config.parse_warnings))

    def test_detail_table_with_conflicting_policy_status_is_not_used(self) -> None:
        page = _Page(
            "Firebox Configuration Report",
            "Order  Status  Action  Policy Name  Log  Alarm\n"
            "1  Disabled  Allow  Broad  Enabled  Disabled\n"
            "Firewall Policies Details\n"
            "Broad\nStatus      Action            From                To\n"
            "Enabled     Allow       Any                 Any\n"
            "                         Protocol        TCP\n",
        )
        with patch(
            "audit_workbench.firewall.parsers.watchguard.PdfReader",
            return_value=SimpleNamespace(is_encrypted=False, pages=[page]),
        ):
            config = WatchGuardParser().parse("report.pdf")
        self.assertEqual(config.rules[0].source_addresses, [])
        self.assertIn("Access and services", config.unavailable_review_areas)

    def test_rejects_pdf_without_policy_summary(self) -> None:
        page = _Page("Firebox Configuration Report", "Report without a policy table")
        with patch(
            "audit_workbench.firewall.parsers.watchguard.PdfReader",
            return_value=SimpleNamespace(is_encrypted=False, pages=[page]),
        ):
            with self.assertRaisesRegex(ValueError, "policy-summary table"):
                WatchGuardParser().parse("report.pdf")
