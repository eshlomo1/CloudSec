# Entra Agent Identity Inventory

`Find-EntraAgentIdentity.ps1` inventories Microsoft Entra agent identities and
creates an interactive HTML report for reviewing the identities, their related
directory objects, and potential configuration gaps.

This folder also includes
`Find-EntraAgentID-Log-Abuse.ps1`, a control-validation script that checks
blueprint and agent identity ownership, credential hygiene, lineage, audit-log
coverage, and optional remediation/write-test workflows.

## Features

- Inventories agent identities and optionally filters them by object ID or display-name substring.
- Reports agent identities, agent users, blueprints, blueprint principals, owners, sponsors, credentials, memberships, permissions, and related objects.
- Groups findings into risk, gap, and review categories.
- Generates an HTML overview plus one detail tab per agent identity.
- Opens the completed report automatically in the default browser.

## Prerequisites

- PowerShell 7 or Windows PowerShell 5.1 with the Microsoft Graph modules available.
- The `Microsoft.Graph.Authentication` module.
- Permission to sign in and consent to Microsoft Graph delegated permissions.

Install the authentication module for the current user:

```powershell
Install-Module Microsoft.Graph.Authentication -Scope CurrentUser
```

The script requests these delegated scopes:

- `AgentIdentity.Read.All`
- `AgentIdentityBlueprintPrincipal.Read.All`
- `Application.Read.All`
- `Directory.Read.All`

The signed-in account must be able to read the directory objects and relationships
included in the report. Report completeness depends on the account's permissions,
tenant configuration, licensing, and log retention.

## Usage

Run the script from its folder:

```powershell
cd 05-Tooling-Scripts/PowerStuff/EntraAgentID/EntraAgentID
.\Find-EntraAgentIdentity.ps1
```

By default, the script discovers all agent identities in the tenant and writes
`EntraAgentIdentityReport.html` to the current directory.

### Common examples

Inventory the entire tenant:

```powershell
.\Find-EntraAgentIdentity.ps1
```

Inventory one agent identity by object ID:

```powershell
.\Find-EntraAgentIdentity.ps1 -AgentId "00000000-0000-0000-0000-000000000000"
```

Filter identities by display-name substring:

```powershell
.\Find-EntraAgentIdentity.ps1 -DisplayName "Finance Agent"
```

Connect to a specific tenant and save the report to a custom path:

```powershell
.\Find-EntraAgentIdentity.ps1 `
  -TenantId "00000000-0000-0000-0000-000000000000" `
  -DisplayName "Finance Agent" `
  -OutputPath ".\Finance-Agent-Report.html"
```

## Result

![Entra Agent Identity report overview](./entra-agent-report.png)

## Parameters

| Parameter | Type | Description |
|---|---|---|
| `AgentId` | `string` | Agent identity service-principal object ID. When supplied, only that object is queried and it must be an Entra agent identity. |
| `DisplayName` | `string` | Case-insensitive display-name substring used to filter a tenant-wide agent inventory. |
| `TenantId` | `string` | Optional tenant ID passed to `Connect-MgGraph`. |
| `OutputPath` | `string` | Optional HTML output path. Defaults to `EntraAgentIdentityReport.html` in the current directory. |

## Control and log-validation script

Run the controls assessment without write operations:

```powershell
.\Find-EntraAgentID-Log-Abuse.ps1 -TenantId "00000000-0000-0000-0000-000000000000"
```

The script inventories blueprints and agent identities, checks owner/sponsor
coverage, credential expiry and validity, agent-to-blueprint lineage,
Microsoft-disabled status, and directory-audit events from the previous 30 days.
It writes the console findings and export summary to JSON.

### Control-script parameters

| Parameter | Type | Default | Description |
|---|---|---|---|
| `TenantId` | `string` | Required | Microsoft Entra tenant ID used for the Graph connection. |
| `RunCredentialAlertTest` | `switch` | Off | Adds and removes a test credential on the specified blueprint. |
| `TargetBlueprintAppId` | `string` | None | Blueprint application ID required for the credential-alert test. |
| `CredentialMaxAgeDays` | `int` | `180` | Maximum accepted credential remaining-validity threshold. Valid range: 1–3650. |
| `RemediateOwnership` | `switch` | Off | Adds missing owner/sponsor relationships. |
| `SkipCredentialRollback` | `switch` | Off | Leaves the alert-test credential live; manual removal is required. |
| `OutputPath` | `string` | Timestamped JSON in the current directory | Path for exported findings and actions. |
| `DefaultOwnerUserId` | `string` | None | Owner object ID or UPN used for remediation. |
| `DefaultSponsorUserId` | `string` | None | Sponsor object ID or UPN used for remediation. |

The default read scopes are `AgentIdentity.Read.All`, `Application.Read.All`,
`AuditLog.Read.All`, and `Directory.Read.All`.

### Optional credential-alert test

```powershell
.\Find-EntraAgentID-Log-Abuse.ps1 `
  -TenantId "00000000-0000-0000-0000-000000000000" `
  -RunCredentialAlertTest `
  -TargetBlueprintAppId "11111111-2222-3333-4444-555555555555"
```

This requires `AgentIdentityBlueprint.AddRemoveCreds.All`. It adds one password
credential to the selected blueprint and removes it after 10 seconds by default.
Use `-SkipCredentialRollback` to leave the credential live for further testing;
the script prints the exact removal command.

### Optional ownership remediation

```powershell
.\Find-EntraAgentID-Log-Abuse.ps1 `
  -TenantId "00000000-0000-0000-0000-000000000000" `
  -RemediateOwnership `
  -DefaultOwnerUserId "owner@contoso.onmicrosoft.com" `
  -DefaultSponsorUserId "sponsor@contoso.onmicrosoft.com"
```

Ownership remediation requires `Application.ReadWrite.All` and at least one
default owner or sponsor. It adds only missing relationships and does not replace
or remove existing owners or sponsors. Owner and sponsor values accept a user
object ID or UPN and are resolved against the selected tenant.

## Report contents

The generated report includes:

- An overview table of discovered agents, enabled state, event counts, and findings.
- Per-agent risks and gaps.
- Sign-in and directory audit evidence.
- Agent identity attributes.
- Blueprint and blueprint-principal details.
- Agent-user relationships.
- Owners, sponsors, credentials, memberships, app-role assignments, permission grants, and created or owned objects.

The report may label missing sponsors or owners, missing or unresolved blueprints,
expired or soon-to-expire credentials, incomplete log queries, or a lack of matching
log evidence as findings.

## Notes and limitations

- The script uses Microsoft Graph read operations and delegated authentication.
- A finding does not by itself prove a vulnerability or misconfiguration.
- Empty sign-in or audit results do not prove that logging is disabled. Licensing,
  retention, permissions, tenant configuration, and whether relevant activity
  occurred can affect results.
- The inventory is a point-in-time snapshot and is not a substitute for a complete
  security assessment.
