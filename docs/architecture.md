# Architecture

The interactive menu brings the migrated Audit Companion and Firewall-Audit
workflows together. MDM, Microsoft Always On VPN, BeyondTrust PRA and VoIP
retain their original guided questions and reports. Firewall configuration
reviews retain the original parser checks and reports. The evidence source
selected for a migrated guided review is recorded in its context.

The Workbench-native Barracuda and firewall packs use a separate evidence
model, which separates assessment content from collection and reporting:

1. **Assessment packs** define controls, expected outcomes, context, and
   evidence guidance.
2. **Collection methods** gather observations through a client interview, a
   direct UI review, or a configuration parser.
3. **Normalized results** retain the control, outcome, method, evidence
   description, optional source location, assessor notes, and applicable scope.
4. **Reporting** exports those results to JSON and self-contained HTML.

## Result reconciliation

Each method produces an observation rather than overwriting another method's
answer. When decisive outcomes disagree, the effective status is
`conflicting`; the individual observations remain available for assessor
resolution. An `unknown` observation alongside a decisive result yields
`needs_review`. `unknown` and `not_assessed` remain distinct from a compliant
result. Decisive configuration and applicability observations require at least
one evidence item. Interview and UI review observations can instead be recorded
with optional assessor notes, including without notes.
Controls can repeat over selected context values, keeping each platform or
environment scope independent during reconciliation.

## Configuration adapters

Product-specific parsers can be installed as Python entry points in the
`audit_workbench.configuration_adapters` group. An adapter implements:

- `name`: a readable adapter name.
- `supports(source: Path) -> bool`: whether it accepts the input file.
- `collect_observations(source, pack, context)`: return observations whose
  method is `configuration` and whose control IDs exist in the requested pack.

The core validates control IDs and supported collection methods. Adapters
should return evidence with concise source references such as a configuration
section or line number. They should not place entire customer configuration
files in report evidence.

The bundled firewall adapter maps supported parser findings to firewall controls as `unknown`
observations that require review. The underlying parser limitations remain in
force; absence of a parser finding is recorded as `not_assessed`, not
compliance.

The interactive firewall configuration route uses Firewall-Audit's original
reporting rather than the adapter. The migrated workflows are not yet
normalized into the Workbench-native evidence model, and the CLI cannot merge
separate review runs.

## Review modes

Interview and UI review use the same controls and result format, with their
evidence method recorded separately. Configuration review is deliberately
pluggable because file formats, vendors, and parser coverage differ. Reports
should retain all observations so that conflicting sources are visible rather
than silently reconciled.
