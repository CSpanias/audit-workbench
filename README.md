# Audit Workbench

Audit Workbench brings guided security reviews and firewall configuration
reviews together in an interactive tool.

## Assessment methods

- **Guided review** presents the same questions for a client interview or a
  direct UI review. Choose the evidence source at the start of the review.
- **Firewall configuration review** parses a supplied configuration using the
  migrated Firewall-Audit parsers and produces its original reports.

The initial release includes a Barracuda remote-access VPN review pack. It is a
generic control baseline, not a claim that every control or UI path applies to
every Barracuda gateway. Record the gateway model and firmware before applying
vendor-specific criteria. The Barracuda Network Access Client version alone
does not identify the gateway.

Guided reviews include the existing Audit Companion assessments for MDM,
Microsoft Always On VPN, BeyondTrust PRA, and VoIP. Firewall configuration
review supports FortiOS and Cisco ASA/FTD text exports, limited
policy-summary checks from WatchGuard Firebox configuration report PDFs, and
Barracuda forwarding rule-set checks for unrestricted allow rules, legacy services,
disabled rule logging and temporary access.
Guided reviews show progress and evidence guidance. Configuration reviews show
progress and concise findings in the terminal; configuration details remain in
the generated reports.

## Install

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
```

## Run a review

```powershell
audit-workbench
```

Select Firewall, VPN, MDM, or VoIP, then choose an available review method.
Guided reviews ask whether evidence is client-reported or directly observed.
For VPN reviews, select Microsoft Always On VPN, BeyondTrust PRA, or Barracuda.

Reports are written as JSON and self-contained HTML under
`audit-workbench-reports/` by default. Choose another output directory with:

```powershell
audit-workbench --output-dir reports
```

The existing `packs` and `assess` commands are also available for the
Workbench-native Barracuda and firewall packs. They use the shared evidence
model and are separate from the migrated Audit Companion and Firewall-Audit
report formats.

For CSA Cyber SureFormat XML in supported interactive workflows, run
`audit-workbench --csacyber`. See the [workflow documentation](docs/workflow.md)
for supported assessments and mapping limitations.

## Evidence and privacy

The migrated guided assessments record the chosen evidence source in the
assessment context. They retain their original responses, notes, findings and
curated reports. Firewall reports retain their original parser findings and
limitations. The Workbench-native packs use a separate evidence model. Runs
from different methods cannot yet be combined into one assessment.

Firewall parser findings are review indicators, not proof of reachability or
exploitability. Reports show which review areas are only partially assessed or
not assessed. FortiOS VDOM-scoped exports are not supported. WatchGuard PDF
checks are limited to policy-summary logging, temporary-access names and
literal Any endpoints in supported policy detail tables.

Assessment output may contain customer names, configuration locations, and
security findings. Treat generated reports as sensitive and store or share them
according to the engagement's handling requirements. Do not include raw
customer configurations in public issues or test fixtures.

## Documentation

See the [Audit Workbench documentation](https://cspanias.github.io/audit-workbench/)
for installation, assessment workflows, and parser limitations.

## Development

```powershell
python -m pip install -e ".[dev]"
python -m pytest -q
```

See [the architecture notes](docs/architecture.md) for the shared result model
and configuration adapter contract.
