"""Barracuda rule-set inventory and workflow regression tests."""

import json
from argparse import Namespace

import pytest

from audit_workbench.firewall.analysis.barracuda_checks import run_barracuda_checks
from audit_workbench.firewall.cli.audit import run_audit_workflow
from audit_workbench.firewall.common.vendor_detection import VendorDetector
from audit_workbench.firewall.parsers.barracuda import BarracudaParser
from audit_workbench.firewall.reporting.findings import build_report
from audit_workbench.firewall.reporting.html import render_html
from audit_workbench.integrations.firewall_audit import FirewallAuditAdapter
from audit_workbench.packs import load_builtin_pack


EXPORT = """\
RuleSet{
 featureLevel={23}
 netobj={
  NetSet{
   name={Servers}
   list={
    NetEntry{
     addr={192.0.2.0/8}
    }
    NetRef{
     ref={Other network}
    }
   }
   neglist={
    NetEntry{
     addr={192.0.2.20}
    }
   }
  }
  NetESet{
   name={Dynamic network}
  }
 }
 srvobj={
  ServiceSet{
   name={POS service}
   list={
    ServiceEntryTCP{
     portLimit={ 443 8443}
    }
    ServiceRef{
     ref={Other service}
    }
   }
  }
 }
 rules={
  Rule{
   name={Temporary POS test}
   comment={do-not-export-this-secret}
   src={
    NetRef{
     ref={Servers}
    }
   }
   dstExplicit={
    NetSet{
     list={
      NetEntry{
       addr={198.51.100.10}
      }
     }
     neglist={}
    }
   }
   srv={
    ServiceRef{
     ref={POS service}
    }
   }
   action={
    ActionPass{
     bothWays={1}
    }
   }
   deactivated={0}
   srcBlock={1}
  }
  Rule{
   name={disabled rule}
   srcExplicit={
    NetSet{
     list={}
     neglist={}
    }
   }
   dst={
    NetRef{
     ref={Dynamic network}
    }
   }
   srvExplicit={
    ServiceSet{
     list={
      ServiceEntryUDP{
       portLimit={ 45000-55000}
      }
     }
    }
   }
   action={
    ActionBlock{
    }
   }
   deactivated={1}
  }
  Rule{
   name={Open admin}
   src={
    NetRef{
     ref={Any}
    }
   }
   dst={
    NetRef{
     ref={Any}
    }
   }
   srv={
    ServiceRef{
     ref={Telnet}
    }
   }
   action={
    ActionPass{
    }
   }
   deactivated={0}
  }
 }
 sublists={
  RuleList{
   name={Additional}
   rules={}
  }
 }
}
"""


def test_barracuda_inventory_and_workflow(tmp_path):
    source = tmp_path / "example.fwrule7"
    source.write_text(EXPORT, encoding="utf-8")
    assert VendorDetector.detect(str(source)) == "barracuda"
    assert FirewallAuditAdapter().supports(source)
    config = BarracudaParser().parse(str(source))
    assert [rule.action for rule in config.rules] == ["allow", "deny", "allow"]
    assert [rule.enabled for rule in config.rules] == [True, False, True]
    assert config.rules[0].source_addresses == ["Servers"]
    assert config.rules[0].destination_addresses == ["198.51.100.10"]
    assert config.rules[0].services == ["POS service"]
    assert config.rules[1].source_addresses == ["[empty network set: verify]"]
    assert config.rules[1].services == ["UDP: 45000-55000"]
    assert config.address_definitions["Servers"]["exclusions"] == "192.0.2.20"
    assert config.address_definitions["Servers"]["members"] == "192.0.2.0/24, Other network"
    assert config.address_definitions["Dynamic network"]["type"] == "NetESet (not resolved)"
    assert config.service_definitions["POS service"]["entries"] == [
        "TCP: 443 8443", "Other service"
    ]

    findings = run_barracuda_checks(config)
    assert sorted(finding.id for finding in findings) == [
        "broad-allow-rule", "legacy-service-policy", "temporary-access-review"
    ]
    evidence = next(
        finding for finding in findings if finding.id == "temporary-access-review"
    ).data["rules"][0]
    assert "source_negated" not in evidence
    assert "source_address_scopes" not in evidence
    report = build_report(config, findings, source.name, ["192.0.2.10"])
    assert report["assessment_context"]["addresses_available"] is False
    assert not report["assessment_context"]["excluded_rules"]
    assert report["access_control"]["policies"][0]["qualifiers"]["srcBlock"] == "1"
    assert any("additional rule list" in warning for warning in report["parse_warnings"])
    html = render_html(report)
    for inventory_heading in (
        "Forwarding rule inventory", "Network object inventory", "Service object inventory"
    ):
        assert inventory_heading not in html
    assert "Open admin" in html
    assert "Temporary POS test" in html
    assert "do-not-export-this-secret" not in html

    run_audit_workflow(Namespace(
        config=str(source), output_dir=str(tmp_path), assessment_ip=["192.0.2.10"],
        csacyber=False,
    ))
    result = json.loads(next(tmp_path.glob("*.json")).read_text(encoding="utf-8"))
    assert len(result["access_control"]["policies"]) == 3
    assert len(list(tmp_path.glob("*.html"))) == 1

    adapter = FirewallAuditAdapter()
    result = adapter.collect_observations(source, load_builtin_pack("firewall-configuration"), {})
    assert {observation.control_id for observation in result.observations} >= {
        "temporary-access-review"
    }


def test_barracuda_host_bit_notation_is_converted():
    from audit_workbench.firewall.parsers.barracuda import _normalise_address

    assert _normalise_address("0.0.0.0/32") == "0.0.0.0/0"
    assert _normalise_address("10.0.0.0/24") == "10.0.0.0/8"
    assert _normalise_address("172.16.0.0/20") == "172.16.0.0/12"
    assert _normalise_address("10.233.2.5/8") == "10.233.2.0/24"
    assert _normalise_address("198.51.100.10") == "198.51.100.10"
    assert _normalise_address("::/128") == "::/0"
    assert _normalise_address("192.0.2.1/40") == "192.0.2.1/40"


def test_barracuda_rejects_incomplete_and_ambiguous_exports(tmp_path):
    source = tmp_path / "broken.txt"
    source.write_text(EXPORT[:-2], encoding="utf-8")
    with pytest.raises(ValueError, match="Incomplete"):
        BarracudaParser().parse(str(source))
    source.write_text(EXPORT.replace("deactivated={0}", "deactivated={unknown}"), encoding="utf-8")
    with pytest.raises(ValueError, match="unknown activation state"):
        BarracudaParser().parse(str(source))
