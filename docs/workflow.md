# Workflow and reports

Only assess systems and configurations you are authorised to review.

```powershell
audit-workbench
```

Choose an assessment area, then an available method. For a guided review,
select whether evidence is client-reported or directly observed. Enter the
requested context, answer each applicable control, and add optional notes.

For a firewall configuration review, supply the file path and optionally enter
assessment host IP addresses. The tool detects the format, runs the checks
supported for it, and shows findings and limitations in the terminal.

Reports are written under `audit-workbench-reports` by default. Change the
parent directory with:

```powershell
audit-workbench --output-dir reports
```

Guided and configuration workflows write JSON and self-contained HTML
reports. Their layouts differ because the existing guided and firewall
workflows retain their original result models. Workbench-native packs use a
separate model; separate runs cannot currently be merged.

The optional `audit-workbench packs` and `audit-workbench assess` commands
operate on Workbench-native packs and are not required for the menu. Use
`audit-workbench assess --help` for their options.

## CSA Cyber SureFormat XML

Start the interactive menu with:

```powershell
audit-workbench --csacyber
```

SureFormat export is available for firewall configuration reviews and the
migrated MDM, Microsoft Always On VPN, BeyondTrust PRA and VoIP guided
reviews. It is not available for Workbench-native firewall or Barracuda guided
reviews, or for the direct `assess` command.

Supported workflows write HTML and SureFormat XML instead of JSON. Mappings
use the assessment and finding identifiers defined in the relevant packs or
firewall finding definitions. Unmapped findings are reported in the terminal
and omitted as separate XML items; review the HTML report for the full results.
Cisco-specific review indicators are currently unmapped.
Some guided reviews request a hostname for each assessment scope.

!!! warning "Sensitive information"
    Configuration files and reports can contain customer and network details.
    Keep them in approved storage and review them before sharing. Do not add
    customer files or report extracts to public issues or fixtures.
