# Audit Workbench

Audit Workbench is a shared framework for assessor-led security reviews and
configuration-driven assessments. It keeps assessment controls, evidence, and
results consistent while allowing different ways to gather evidence.

## Assessment methods

- **Interview** records what a client reports during a call.
- **UI review** records what an assessor directly observes in a product UI.
- **Configuration review** accepts product-specific parser adapters. Adapters
  return normalized control observations; parser logic stays separate from the
  assessment and reporting core.

The initial release includes a Barracuda remote-access VPN review pack. It is a
generic control baseline, not a claim that every control or UI path applies to
every Barracuda gateway. Record the gateway model and firmware before applying
vendor-specific criteria. The Barracuda Network Access Client version alone
does not identify the gateway.

The existing MDM, Microsoft Always On VPN, BeyondTrust PRA, and VoIP packs have
not yet been migrated into this new result model. This repository establishes
the shared foundation and initial Barracuda and firewall packs; it does not
replace those existing tools yet.

## Install

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
```

## Run a review

```powershell
audit-workbench packs
audit-workbench assess barracuda-remote-access --method interview
audit-workbench assess barracuda-remote-access --method ui-review
```

Reports are written as JSON and self-contained HTML under
`audit-workbench-reports/` by default. Choose another output directory with
`--output-dir`.

Configuration review is available through the adapter interface. No
configuration parser is installed by default. Install the optional firewall
integration with `python -m pip install -e ".[firewall]"` to enable firewall
configuration reviews using the existing firewall-audit parsers.

```powershell
python -m pip install -e ".[firewall]"
audit-workbench assess firewall-configuration --method configuration --source firewall.conf
```

The firewall adapter reports parser indicators as `unknown` observations that
require assessor validation. A control without a parser finding remains
`not_assessed`, not compliant.

## Evidence and privacy

Each observation retains its method, outcome, evidence description, optional
source location, and assessor notes. Conflicting outcomes from different
methods are surfaced as conflicts rather than silently overwritten.
An unresolved `unknown` observation alongside a decisive status yields
`needs_review`, not a clean pass.

Assessment output may contain customer names, configuration locations, and
security findings. Treat generated reports as sensitive and store or share them
according to the engagement's handling requirements. Do not include raw
customer configurations in public issues or test fixtures.

## Development

```powershell
python -m pip install -e ".[dev]"
python -m pytest -q
```

See [the architecture notes](docs/architecture.md) for the shared result model
and configuration adapter contract.
