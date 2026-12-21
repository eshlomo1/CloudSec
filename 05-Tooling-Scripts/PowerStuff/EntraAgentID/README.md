# Entra Agent Identity Tools

This folder contains two PowerShell tools for Microsoft Entra Agent Identity governance and validation.

## Tools

| Tool | Purpose |
|---|---|
| [`EntraAgentID/Find-EntraAgentIdentity.ps1`](./EntraAgentID/Find-EntraAgentIdentity.ps1) | Inventories agent identities and creates an interactive HTML report. |
| [`EntraAgentID/Find-EntraAgentID-Log-Abuse.ps1`](./EntraAgentID/Find-EntraAgentID-Log-Abuse.ps1) | Validates blueprint and agent identity ownership, credential hygiene, lineage, audit coverage, and optional write controls. |

## Prerequisites

- PowerShell 7 or Windows PowerShell 5.1
- `Microsoft.Graph.Authentication`
- Permission to consent to the delegated Microsoft Graph scopes used by the selected tool

Install the authentication module for the current user:

```powershell
Install-Module Microsoft.Graph.Authentication -Scope CurrentUser
```

Run tools from their folder or with an explicit path:

```powershell
cd 05-Tooling-Scripts/PowerStuff/EntraAgentID/EntraAgentID
```

## Inventory report

```powershell
.\Find-EntraAgentIdentity.ps1
```

The inventory script discovers agent identities and writes `EntraAgentIdentityReport.html`
to the current directory. It can filter the inventory by agent object ID or display name:

```powershell
.\Find-EntraAgentIdentity.ps1 -AgentId "00000000-0000-0000-0000-000000000000"
.\Find-EntraAgentIdentity.ps1 -DisplayName "Finance Agent"
.\Find-EntraAgentIdentity.ps1 -TenantId "00000000-0000-0000-0000-000000000000" -OutputPath ".\Finance-Agent-Report.html"
```

The script requests these delegated read scopes:

- `AgentIdentity.Read.All`
- `AgentIdentityBlueprintPrincipal.Read.All`
- `Application.Read.All`
- `Directory.Read.All`

The generated report includes an overview and one detail tab per agent identity,
covering blueprints, agent users, owners, sponsors, credentials, memberships,
permissions, audit evidence, and configuration findings.

![Entra Agent Identity report overview](./EntraAgentID/entra-agent-report.png)

## Control and log-validation script

`Find-EntraAgentID-Log-Abuse.ps1` performs a read-focused controls assessment
without creating agent identities or acquiring tokens as a blueprint principal.
By default, it exports results to a timestamped JSON file in the current directory.

```powershell
.\Find-EntraAgentID-Log-Abuse.ps1 `
  -TenantId "00000000-0000-0000-0000-000000000000"
```

Specify an output file and credential-validity threshold:

```powershell
.\Find-EntraAgentID-Log-Abuse.ps1 `
  -TenantId "00000000-0000-0000-0000-000000000000" `
  -CredentialMaxAgeDays 180 `
  -OutputPath ".\results\controls.json"
```

The script checks for:

- Missing blueprint and agent identity owners or sponsors
- Blueprint credentials that are expired, missing an expiry, or valid beyond the configured threshold
- Agent identities that cannot be traced to a detected blueprint
- Microsoft-disabled identities and locally disabled identities
- Credential-related audit events in the previous 30 days
- Existing blueprint credential count and validity

Findings are printed as `HIGH`, `MEDIUM`, `LOW`, or `INFO` and exported with the
run timestamp and exact action results.

### Read scopes

The default assessment requests:

- `AgentIdentity.Read.All`
- `Application.Read.All`
- `AuditLog.Read.All`
- `Directory.Read.All`

### Credential-alert test

The credential-alert test is opt-in and write-capable. It adds one password
credential to a specified blueprint for one hour, waits 10 seconds, and removes
it by default. This validates whether credential additions appear in the tenant's
alerting or SIEM pipeline.

```powershell
.\Find-EntraAgentID-Log-Abuse.ps1 `
  -TenantId "00000000-0000-0000-0000-000000000000" `
  -RunCredentialAlertTest `
  -TargetBlueprintAppId "11111111-2222-3333-4444-555555555555"
```

This mode requires `AgentIdentityBlueprint.AddRemoveCreds.All`. It requires
`-TargetBlueprintAppId`, and the target must be an application detected as an
Agent Identity Blueprint during the inventory pass.

By default, `SupportsShouldProcess` can prompt for confirmation because the script
uses a `High` confirmation impact. Use `-SkipCredentialRollback` only if you
intend to leave the test credential live; the script prints the exact removal
command to clean it up manually.

```powershell
.\Find-EntraAgentID-Log-Abuse.ps1 `
  -TenantId "00000000-0000-0000-0000-000000000000" `
  -RunCredentialAlertTest `
  -TargetBlueprintAppId "11111111-2222-3333-4444-555555555555" `
  -SkipCredentialRollback
```

### Ownership remediation

Ownership remediation is also opt-in and write-capable. It adds an owner and/or
sponsor only to objects that have none in that role; it never removes or replaces
an existing relationship.

```powershell
.\Find-EntraAgentID-Log-Abuse.ps1 `
  -TenantId "00000000-0000-0000-0000-000000000000" `
  -RemediateOwnership `
  -DefaultOwnerUserId "owner@contoso.onmicrosoft.com" `
  -DefaultSponsorUserId "sponsor@contoso.onmicrosoft.com"
```

`-DefaultOwnerUserId` and `-DefaultSponsorUserId` accept either a user object ID
or a UPN. The script resolves each value in the selected tenant and requires
`Application.ReadWrite.All` for remediation.

At least one default owner or sponsor must be supplied with `-RemediateOwnership`.
An explicit `-Confirm` or `-WhatIf` can be used to control write operations.

## Control-script parameters

| Parameter | Type | Default | Description |
|---|---|---|---|
| `TenantId` | `string` | Required | Microsoft Entra tenant ID used for the Graph connection. |
| `RunCredentialAlertTest` | `switch` | Off | Adds and then removes a test credential on the specified blueprint. |
| `TargetBlueprintAppId` | `string` | None | Blueprint application ID for the credential-alert test. |
| `CredentialMaxAgeDays` | `int` | `180` | Maximum accepted credential remaining-validity threshold. Valid range: 1–3650. |
| `RemediateOwnership` | `switch` | Off | Adds missing owner/sponsor relationships. |
| `SkipCredentialRollback` | `switch` | Off | Leaves the alert-test credential live for additional testing. |
| `OutputPath` | `string` | Timestamped JSON in the current directory | Path for exported findings and actions. |
| `DefaultOwnerUserId` | `string` | None | Owner object ID or UPN used for remediation. |
| `DefaultSponsorUserId` | `string` | None | Sponsor object ID or UPN used for remediation. |

## Notes and limitations

- Findings are control observations, not proof of a vulnerability.
- Audit-log coverage depends on licensing, retention, diagnostic settings, and the signed-in account's permissions.
- A lack of current audit events does not prove that logging is disabled.
- The credential test only validates the add/removal event path; it does not guarantee a specific SIEM or SOC alert.
- A point-in-time inventory is not a substitute for a complete security assessment.
