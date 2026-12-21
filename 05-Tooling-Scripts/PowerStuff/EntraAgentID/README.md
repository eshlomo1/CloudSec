# Entra Agent Identity Inventory

`Find-EntraAgentIdentity.ps1` inventories Microsoft Entra agent identities and
creates an interactive HTML report for reviewing the identities, their related
directory objects, and potential configuration gaps.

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
