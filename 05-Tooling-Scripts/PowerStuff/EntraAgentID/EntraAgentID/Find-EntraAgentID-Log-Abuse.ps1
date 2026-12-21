<#
.SYNOPSIS
    Validates security controls around Entra Agent ID Blueprints in a tenant.

.DESCRIPTION
    Checks whether the controls Microsoft
    documents for this surface are actually enforced:

      - Agent identities and blueprints have owners and sponsors
      - Ownerless and sponsorless objects are flagged as governance gaps
      - Blueprint credentials have an expiry within the configured remaining-validity threshold
      - Every agent identity is traceable to a detected blueprint
      - Microsoft-disabled agent identities and recent credential audit coverage are reported
      - (Optional, opt-in) Whether a caller holding only
        AgentIdentityBlueprint.AddRemoveCreds.All can add a credential without a
        second approval step; the operator can then verify alerting in their SIEM.
      - (Optional, opt-in) Remediate ownership gaps found above by binding a
        specified owner and/or sponsor to every blueprint/agent identity that
        is missing one, so the finding can be fixed in the same pass it was
        detected in.

    This does not perform any attack simulation. It reports findings; it does not
    exploit anything. The optional credential-alert test adds, by default,
    immediately removes a single test credential on a blueprint you specify,
    purely to confirm whether credential additions are alerted on -- it requires
    an explicit -RunCredentialAlertTest switch and a -TargetBlueprintAppId you
    choose. Pass -SkipCredentialRollback to leave the added test credential live
    instead of auto-removing it (e.g. to keep testing against it); the script
    still prints the exact removePassword command to clean it up yourself. The
    optional ownership remediation only ever ADDS an owner/sponsor reference to an
    object that currently has none in that role; it never removes or replaces an
    existing owner or sponsor, and it requires an explicit -RemediateOwnership
    switch plus at least one of -DefaultOwnerUserId / -DefaultSponsorUserId.

.NOTES
    Requires: Microsoft.Graph.Authentication, Microsoft.Graph.Applications (PowerShell 7+)
    Run with least-privilege read scopes unless you opt into a write test.

.EXAMPLE
    # Detection-only pass against the lab tenant, read scopes only. Results are
    # auto-written to a timestamped JSON file in the current directory; pass
    # -OutputPath to control the name/location yourself.
    ./Find-EntraAgentID-Log-Abuse.ps1 -TenantId dbf22f42-e951-4d07-8579-1400a6f9a473 `
        -OutputPath ./results/run1.json

.EXAMPLE
    # Detection pass, then the opt-in credential-add alert test against one named
    # blueprint app. Get the appId from the blueprint inventory output of a prior
    # detection-only run (the "Blueprint: <name> (<appId>)" line), or look it up:
    #   (Get-MgApplication -Filter "displayName eq 'Demo-Finance-Agent-Blueprint'").AppId
    ./Find-EntraAgentID-Log-Abuse.ps1 -TenantId dbf22f42-e951-4d07-8579-1400a6f9a473 `
        -RunCredentialAlertTest -TargetBlueprintAppId 11111111-2222-3333-4444-555555555555

.EXAMPLE
    # Detection pass, then bind an owner and sponsor to every blueprint/agent
    # identity found with none. -DefaultOwnerUserId/-DefaultSponsorUserId accept
    # EITHER a UPN or a user object id directly -- the script resolves and
    # validates it against this tenant itself, no separate Connect-MgGraph /
    # Get-MgUser steps needed. Swap in the UPNs of the accounts that should be
    # accountable for your lab's objects.
    ./Find-EntraAgentID-Log-Abuse.ps1 -TenantId dbf22f42-e951-4d07-8579-1400a6f9a473 `
        -RemediateOwnership `
        -DefaultOwnerUserId "owner@yourlabtenant.onmicrosoft.com" `
        -DefaultSponsorUserId "sponsor@yourlabtenant.onmicrosoft.com"
#>

[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)]
    [string]$TenantId,

    [Parameter(Mandatory = $false)]
    [switch]$RunCredentialAlertTest,

    [Parameter(Mandatory = $false)]
    [string]$TargetBlueprintAppId,

    [Parameter(Mandatory = $false)]
    [ValidateRange(1, 3650)]
    [int]$CredentialMaxAgeDays = 180,

    [Parameter(Mandatory = $false)]
    [switch]$RemediateOwnership,

    [Parameter(Mandatory = $false)]
    [switch]$SkipCredentialRollback,

    [Parameter(Mandatory = $false)]
    [string]$OutputPath,

    [Parameter(Mandatory = $false)]
    [string]$DefaultOwnerUserId,     # accepts a user object id OR a UPN -- resolved against Graph at runtime

    [Parameter(Mandatory = $false)]
    [string]$DefaultSponsorUserId    # accepts a user object id OR a UPN -- resolved against Graph at runtime
)

$ErrorActionPreference = 'Stop'

function Write-Section($title) {
    Write-Host ""
    Write-Host "== $title ==" -ForegroundColor Cyan
}

function Write-Finding($severity, $text) {
    $color = switch ($severity) {
        'HIGH'   { 'Red' }
        'MEDIUM' { 'Yellow' }
        'LOW'    { 'Gray' }
        'INFO'   { 'White' }
        default  { 'White' }
    }
    Write-Host "[$severity] $text" -ForegroundColor $color
}

function Get-GraphCollection {
    param(
        [Parameter(Mandatory)]
        [string] $Uri
    )

    $items = [System.Collections.Generic.List[object]]::new()
    $nextUri = $Uri
    while ($nextUri) {
        $response = Invoke-MgGraphRequest -Method GET -Uri $nextUri
        foreach ($item in $response.value) {
            if ($null -ne $item) {
                $items.Add($item)
            }
        }
        $nextUri = $response.'@odata.nextLink'
    }

    return $items.ToArray()
}

# ------------------------------------------------------------------
# Connect with read-only scopes by default. Write scope is requested
# only when the caller explicitly opts into the alert test.
# ------------------------------------------------------------------
$readScopes = @(
    "AgentIdentity.Read.All",
    "Application.Read.All",
    "AuditLog.Read.All",
    "Directory.Read.All"
)

$scopes = $readScopes
if ($RunCredentialAlertTest) {
    if (-not $TargetBlueprintAppId) {
        throw "RunCredentialAlertTest requires -TargetBlueprintAppId."
    }
    $scopes += "AgentIdentityBlueprint.AddRemoveCreds.All"
}
if ($RemediateOwnership) {
    if (-not $DefaultOwnerUserId -and -not $DefaultSponsorUserId) {
        throw "RemediateOwnership requires -DefaultOwnerUserId and/or -DefaultSponsorUserId."
    }
    # Owners are bound via Application.ReadWrite.All / Directory scopes; sponsors on
    # the preview Agent ID objects ride the same application/servicePrincipal write
    # surface, so no additional scope beyond ReadWrite is needed here.
    $scopes += "Application.ReadWrite.All"
}

Connect-MgGraph -Scopes $scopes -TenantId $TenantId | Out-Null
Write-Host "Connected to tenant $TenantId with scopes: $($scopes -join ', ')"

$findings = New-Object System.Collections.Generic.List[object]
$remediations = New-Object System.Collections.Generic.List[object]

function Resolve-GraphUserId {
    # Resolves a -DefaultOwnerUserId / -DefaultSponsorUserId value to a user
    # object id by looking it up in Graph directly -- no separate Connect-MgGraph
    # / Get-MgUser steps needed beforehand. Accepts EITHER a user object id OR a
    # UPN (GET /users/{id-or-userPrincipalName} takes either). Catches the common
    # failure mode: an empty value, a placeholder UPN (e.g. the ones in this
    # script's own earlier help text), or an id/UPN that doesn't exist in this
    # tenant -- and fails with a reason instead of a bare parameter-count error.
    param(
        [Parameter(Mandatory)] [string] $ParameterName,
        [Parameter(Mandatory)] [AllowEmptyString()] [string] $Value
    )

    if ([string]::IsNullOrWhiteSpace($Value)) {
        throw "-$ParameterName was passed but is empty."
    }

    try {
        $user = Invoke-MgGraphRequest -Method GET -Uri "https://graph.microsoft.com/v1.0/users/$Value`?`$select=id,displayName,userPrincipalName"
        Write-Host "-$ParameterName resolved: $($user.displayName) ($($user.userPrincipalName))"
        return $user.id
    } catch {
        $err = $_.Exception.Message
        throw "-$ParameterName value '$Value' did not resolve to a user in tenant $TenantId (Graph error: $err). Pass either a real user object id or UPN from this tenant -- a placeholder like 'owner@yourlabtenant.onmicrosoft.com' or an id/UPN from a different tenant will fail here."
    }
}

if ($RemediateOwnership) {
    if ($DefaultOwnerUserId) {
        $DefaultOwnerUserId = Resolve-GraphUserId -ParameterName 'DefaultOwnerUserId' -Value $DefaultOwnerUserId
    }
    if ($DefaultSponsorUserId) {
        $DefaultSponsorUserId = Resolve-GraphUserId -ParameterName 'DefaultSponsorUserId' -Value $DefaultSponsorUserId
    }
}

function Get-GraphErrorDetail {
    # Pulls whatever Graph actually returned on a failed call: HTTP status,
    # Graph error code, and Graph error message, falling back gracefully
    # when any of those aren't present on the exception.
    param([Parameter(Mandatory)] $ErrorRecord)

    $statusCode = $null
    $graphCode = $null
    $graphMessage = $ErrorRecord.Exception.Message

    $resp = $ErrorRecord.Exception.Response
    if ($resp -and $resp.StatusCode) {
        $statusCode = [int]$resp.StatusCode
    }

    # Invoke-MgGraphRequest surfaces Graph's JSON error body either on
    # $ErrorRecord.ErrorDetails.Message or embedded in the exception message.
    $rawBody = $null
    if ($ErrorRecord.ErrorDetails -and $ErrorRecord.ErrorDetails.Message) {
        $rawBody = $ErrorRecord.ErrorDetails.Message
    }
    if ($rawBody) {
        try {
            $parsed = $rawBody | ConvertFrom-Json
            if ($parsed.error) {
                $graphCode = $parsed.error.code
                $graphMessage = $parsed.error.message
            }
        } catch {
            # body wasn't JSON; fall through with raw message
        }
    }

    [pscustomobject]@{
        StatusCode   = $statusCode
        GraphCode    = $graphCode
        GraphMessage = $graphMessage
    }
}

function Add-OwnershipReference {
    param(
        [Parameter(Mandatory)] [string] $ObjectType,   # 'applications' or 'servicePrincipals'
        [Parameter(Mandatory)] [string] $ObjectId,      # the object's own 'id' (not appId)
        [Parameter(Mandatory)] [string] $ObjectName,
        [Parameter(Mandatory)] [ValidateSet('owners','sponsors')] [string] $Relationship,
        [Parameter(Mandatory)] [string] $UserId
    )

    $label = if ($Relationship -eq 'owners') { 'owner' } else { 'sponsor' }
    $actionDesc = "Bind user $UserId as $label on $ObjectName"

    if (-not $PSCmdlet.ShouldProcess($ObjectName, $actionDesc)) {
        return
    }

    $refBody = @{
        "@odata.id" = "https://graph.microsoft.com/v1.0/directoryObjects/$UserId"
    }

    $uri = "https://graph.microsoft.com/v1.0/$ObjectType/$ObjectId/$Relationship/`$ref"

    try {
        # POST .../$ref returns HTTP 204 No Content on success -- there is no
        # response body to show, so the exact result IS "204, bound, no body".
        Invoke-MgGraphRequest -Method POST -Uri $uri -Body ($refBody | ConvertTo-Json) | Out-Null

        $remediations.Add([pscustomobject]@{
            Object       = $ObjectName
            Relationship = $label
            UserId       = $UserId
            Result       = 'Succeeded'
            StatusCode   = 204
            GraphCode    = $null
            GraphMessage = 'No Content (reference created)'
        })
        Write-Finding "INFO" "REMEDIATED (204 No Content): bound $UserId as $label on $ObjectName."
    } catch {
        $err = Get-GraphErrorDetail -ErrorRecord $_
        $remediations.Add([pscustomobject]@{
            Object       = $ObjectName
            Relationship = $label
            UserId       = $UserId
            Result       = 'Failed'
            StatusCode   = $err.StatusCode
            GraphCode    = $err.GraphCode
            GraphMessage = $err.GraphMessage
        })
        Write-Finding "HIGH" "FAILED ($($err.StatusCode) $($err.GraphCode)): could not bind $UserId as $label on ${ObjectName}: $($err.GraphMessage)"
    }
}

# ------------------------------------------------------------------
# 1. Enumerate agent identity blueprints and check owner/sponsor hygiene
# ------------------------------------------------------------------
Write-Section "Blueprint inventory and ownership"

# Agent Identity Blueprints surface as application objects. The name fallback
# is intentionally retained for tenants where preview type metadata is absent.
$applicationSelect = 'id,appId,displayName,tags,keyCredentials,passwordCredentials'
$apps = Get-GraphCollection -Uri "https://graph.microsoft.com/v1.0/applications?`$select=$applicationSelect&`$top=100"
$blueprints = @($apps | Where-Object {
    $_.'@odata.type' -match 'AgentIdentityBlueprint' -or
    $_.tags -contains 'AgentIdentityBlueprint' -or
    $_.displayName -match '(?i)blueprint'
})

if (-not $blueprints -or $blueprints.Count -eq 0) {
    Write-Finding "INFO" "No Agent Identity Blueprint objects detected (feature may be unused or schema differs from this script's assumptions)."
}

foreach ($bp in $blueprints) {
    $appId = $bp.appId
    $displayName = $bp.displayName
    Write-Host ""
    Write-Host "Blueprint: $displayName ($appId)"

    $owners = @()
    $sponsors = @()
    $ownersRetrieved = $false
    $sponsorsRetrieved = $false
    try {
        $owners = Get-GraphCollection -Uri "https://graph.microsoft.com/v1.0/applications/$($bp.id)/owners?`$top=100"
        $ownersRetrieved = $true
    } catch {
        $detail = "Could not retrieve blueprint owners for ${displayName}: $($_.Exception.Message)"
        $findings.Add([pscustomobject]@{Severity='LOW'; Area='Ownership'; Object=$displayName; Detail=$detail})
        Write-Finding "LOW" $detail
    }

    try {
        $sponsors = Get-GraphCollection -Uri "https://graph.microsoft.com/v1.0/applications/$($bp.id)/sponsors?`$top=100"
        $sponsorsRetrieved = $true
    } catch {
        $detail = "Could not retrieve blueprint sponsors for ${displayName}: $($_.Exception.Message)"
        $findings.Add([pscustomobject]@{Severity='LOW'; Area='Ownership'; Object=$displayName; Detail=$detail})
        Write-Finding "LOW" $detail
    }

    if ($ownersRetrieved -and $sponsorsRetrieved) {
        if ($owners.Count -eq 0 -and $sponsors.Count -eq 0) {
            $detail = 'Orphaned blueprint: no owner or sponsor is assigned.'
            $findings.Add([pscustomobject]@{Severity='HIGH'; Area='Ownership'; Object=$displayName; Detail=$detail})
            Write-Finding "HIGH" "$detail ($displayName)"
        } elseif ($owners.Count -eq 0) {
            $detail = 'No technical owner is assigned to this blueprint.'
            $findings.Add([pscustomobject]@{Severity='HIGH'; Area='Ownership'; Object=$displayName; Detail=$detail})
            Write-Finding "HIGH" "$detail ($displayName)"
        } elseif ($sponsors.Count -eq 0) {
            $detail = 'No accountable sponsor is assigned to this blueprint.'
            $findings.Add([pscustomobject]@{Severity='MEDIUM'; Area='Ownership'; Object=$displayName; Detail=$detail})
            Write-Finding "MEDIUM" "$detail ($displayName)"
        } else {
            Write-Finding "INFO" "$($owners.Count) owner(s) and $($sponsors.Count) sponsor(s) on $displayName."
        }

        if ($RemediateOwnership) {
            if ($owners.Count -eq 0 -and $DefaultOwnerUserId) {
                Add-OwnershipReference -ObjectType 'applications' -ObjectId $bp.id -ObjectName $displayName -Relationship 'owners' -UserId $DefaultOwnerUserId
            }
            if ($sponsors.Count -eq 0 -and $DefaultSponsorUserId) {
                Add-OwnershipReference -ObjectType 'applications' -ObjectId $bp.id -ObjectName $displayName -Relationship 'sponsors' -UserId $DefaultSponsorUserId
            }
        }
    }

    # ------------------------------------------------------------------
    # 2. Credential hygiene on the blueprint application itself
    # ------------------------------------------------------------------
    $creds = @()
    $creds += $bp.passwordCredentials
    $creds += $bp.keyCredentials

    if (-not $creds -or $creds.Count -eq 0) {
        Write-Finding "INFO" "No credentials present on $displayName."
    } else {
        foreach ($cred in $creds) {
            $credName = if ($cred.displayName) { $cred.displayName } else { "(unnamed)" }
            $endDate = $cred.endDateTime
            $ageFlag = $null

            if ($endDate) {
                $daysRemaining = [math]::Floor((([datetimeoffset]$endDate).ToUniversalTime() - [datetimeoffset]::UtcNow).TotalDays)
                if ($daysRemaining -lt 0) {
                    $ageFlag = "EXPIRED"
                } elseif ($daysRemaining -gt $CredentialMaxAgeDays) {
                    $ageFlag = "LONG VALIDITY ($daysRemaining days remaining, threshold $CredentialMaxAgeDays)"
                }
            } else {
                $ageFlag = "NO EXPIRY SET"
            }

            if ($ageFlag) {
                $sev = if ($ageFlag -eq "NO EXPIRY SET" -or $ageFlag -eq "EXPIRED") { "HIGH" } else { "MEDIUM" }
                $findings.Add([pscustomobject]@{Severity=$sev; Area='Credential'; Object=$displayName; Detail="Credential '$credName': $ageFlag"})
                Write-Finding $sev "Credential '$credName' on $displayName : $ageFlag"
            } else {
                Write-Finding "INFO" "Credential '$credName' on $displayName within acceptable age window."
            }
        }

        $validCreds = @($creds | Where-Object {
            $_.endDateTime -and ([datetimeoffset]$_.endDateTime).ToUniversalTime() -gt [datetimeoffset]::UtcNow
        })
        if ($validCreds.Count -gt 1) {
            $detail = "$($validCreds.Count) unexpired credentials are present on one blueprint."
            $findings.Add([pscustomobject]@{Severity='MEDIUM'; Area='Credential'; Object=$displayName; Detail=$detail})
            Write-Finding "MEDIUM" "$detail ($displayName)"
        }
    }
}

# ------------------------------------------------------------------
# 3. All agent identities: check ownership, sponsorship, and blueprint lineage
# ------------------------------------------------------------------
Write-Section "Agent identity ownership and lineage"

$agentSelect = 'id,appId,displayName,agentIdentityBlueprintId,accountEnabled,disabledByMicrosoftStatus'
$agentIdentities = Get-GraphCollection -Uri "https://graph.microsoft.com/v1.0/servicePrincipals/microsoft.graph.agentIdentity?`$select=$agentSelect&`$top=100"
$blueprintAppIds = @($blueprints | ForEach-Object { [string]$_.appId })

foreach ($agent in $agentIdentities) {
    $agentName = $agent.displayName
    Write-Host ""
    Write-Host "Agent identity: $agentName ($($agent.id))"

    $agentOwners = @()
    $agentSponsors = @()
    $ownersRetrieved = $false
    $sponsorsRetrieved = $false
    try {
        $agentOwners = Get-GraphCollection -Uri "https://graph.microsoft.com/v1.0/servicePrincipals/$($agent.id)/owners?`$top=100"
        $ownersRetrieved = $true
    } catch {
        $detail = "Could not retrieve agent owners for ${agentName}: $($_.Exception.Message)"
        $findings.Add([pscustomobject]@{Severity='LOW'; Area='Ownership'; Object=$agentName; Detail=$detail})
        Write-Finding "LOW" $detail
    }

    try {
        $agentSponsors = Get-GraphCollection -Uri "https://graph.microsoft.com/v1.0/servicePrincipals/$($agent.id)/sponsors?`$top=100"
        $sponsorsRetrieved = $true
    } catch {
        $detail = "Could not retrieve agent sponsors for ${agentName}: $($_.Exception.Message)"
        $findings.Add([pscustomobject]@{Severity='LOW'; Area='Ownership'; Object=$agentName; Detail=$detail})
        Write-Finding "LOW" $detail
    }

    if ($ownersRetrieved -and $sponsorsRetrieved) {
        if ($agentOwners.Count -eq 0 -and $agentSponsors.Count -eq 0) {
            $detail = 'Orphaned agent identity: no owner or sponsor is assigned.'
            $findings.Add([pscustomobject]@{Severity='HIGH'; Area='Ownership'; Object=$agentName; Detail=$detail})
            Write-Finding "HIGH" "$detail ($agentName)"
        } elseif ($agentOwners.Count -eq 0) {
            $detail = 'No technical owner is assigned to this agent identity.'
            $findings.Add([pscustomobject]@{Severity='HIGH'; Area='Ownership'; Object=$agentName; Detail=$detail})
            Write-Finding "HIGH" "$detail ($agentName)"
        } elseif ($agentSponsors.Count -eq 0) {
            $detail = 'No accountable sponsor is assigned to this agent identity.'
            $findings.Add([pscustomobject]@{Severity='MEDIUM'; Area='Ownership'; Object=$agentName; Detail=$detail})
            Write-Finding "MEDIUM" "$detail ($agentName)"
        } else {
            Write-Finding "INFO" "$($agentOwners.Count) owner(s) and $($agentSponsors.Count) sponsor(s) on $agentName."
        }

        if ($RemediateOwnership) {
            if ($agentOwners.Count -eq 0 -and $DefaultOwnerUserId) {
                Add-OwnershipReference -ObjectType 'servicePrincipals' -ObjectId $agent.id -ObjectName $agentName -Relationship 'owners' -UserId $DefaultOwnerUserId
            }
            if ($agentSponsors.Count -eq 0 -and $DefaultSponsorUserId) {
                Add-OwnershipReference -ObjectType 'servicePrincipals' -ObjectId $agent.id -ObjectName $agentName -Relationship 'sponsors' -UserId $DefaultSponsorUserId
            }
        }
    }

    $parentRef = $agent.agentIdentityBlueprintId
    if ([string]::IsNullOrWhiteSpace([string]$parentRef)) {
        $detail = 'Agent identity has no recorded agentIdentityBlueprintId reference.'
        $findings.Add([pscustomobject]@{Severity='HIGH'; Area='Lineage'; Object=$agentName; Detail=$detail})
        Write-Finding "HIGH" "$detail ($agentName)"
    } elseif ($parentRef -notin $blueprintAppIds) {
        $detail = "Parent blueprint reference '$parentRef' did not resolve to a detected blueprint application."
        $findings.Add([pscustomobject]@{Severity='HIGH'; Area='Lineage'; Object=$agentName; Detail=$detail})
        Write-Finding "HIGH" "$detail ($agentName)"
    } else {
        Write-Finding "INFO" "Agent identity $agentName traces to a detected blueprint."
    }

    if ($null -ne $agent.accountEnabled -and -not [bool]$agent.accountEnabled) {
        $detail = 'Agent identity is disabled; verify that this state is intentional.'
        $findings.Add([pscustomobject]@{Severity='INFO'; Area='Status'; Object=$agentName; Detail=$detail})
        Write-Finding "INFO" "$detail ($agentName)"
    }

    if ($agent.disabledByMicrosoftStatus -and $agent.disabledByMicrosoftStatus -ne 'NotDisabled') {
        $detail = "Microsoft disabled this agent identity: $($agent.disabledByMicrosoftStatus)."
        $findings.Add([pscustomobject]@{Severity='HIGH'; Area='Status'; Object=$agentName; Detail=$detail})
        Write-Finding "HIGH" $detail
    }
}

if (-not $agentIdentities -or $agentIdentities.Count -eq 0) {
    Write-Finding "INFO" "No Entra agent identities found."
}

# ------------------------------------------------------------------
# 4. Audit log coverage: are blueprint credential adds actually logged?
# ------------------------------------------------------------------
Write-Section "Audit log coverage for credential changes"

try {
    $since = [datetime]::UtcNow.AddDays(-30).ToString("yyyy-MM-ddTHH:mm:ssZ")
    $auditFilter = [uri]::EscapeDataString("activityDateTime ge $since and category eq 'ApplicationManagement'")
    $auditUri = "https://graph.microsoft.com/v1.0/auditLogs/directoryAudits?`$filter=$auditFilter&`$top=50"
    $auditEvents = Get-GraphCollection -Uri $auditUri
    $credEvents = @($auditEvents | Where-Object { $_.activityDisplayName -match '(?i)credential' })

    if ($credEvents.Count -eq 0) {
        Write-Finding "MEDIUM" "No credential-related ApplicationManagement audit events in the last 30 days. Confirm this reflects no activity, not a logging gap -- verify diagnostic settings export AAD audit logs to your SIEM."
    } else {
        Write-Finding "INFO" "$($credEvents.Count) credential-related audit event(s) found in the last 30 days -- confirm each is attributable to an expected change window."
    }
} catch {
    Write-Finding "LOW" "Could not query directory audit logs: $($_.Exception.Message)"
}

# ------------------------------------------------------------------
# 5. Optional, explicitly-gated: does adding a credential trigger alerting?
#    This adds ONE short-lived credential to a blueprint you name, then
#    removes it immediately. No token is requested, no child identity is
#    created, no Graph calls are made as the blueprint principal.
# ------------------------------------------------------------------
if ($RunCredentialAlertTest) {
    Write-Section "Credential-add alerting test (opt-in, write + immediate rollback)"

    if ($PSCmdlet.ShouldProcess($TargetBlueprintAppId, "Add and immediately remove a test credential to validate alerting")) {
        $target = $blueprints | Where-Object { $_.appId -eq $TargetBlueprintAppId }
        if (-not $target) {
            Write-Finding "LOW" "TargetBlueprintAppId $TargetBlueprintAppId not found among enumerated blueprints. Aborting write test."
        } else {
            $credBody = @{
                passwordCredential = @{
                    displayName = "control-validation-test-credential"
                    endDateTime = (Get-Date).AddHours(1)
                }
            }
            $added = $null
            try {
                $added = Invoke-MgGraphRequest -Method POST `
                    -Uri "https://graph.microsoft.com/v1.0/applications/$($target.id)/addPassword" `
                    -Body ($credBody | ConvertTo-Json -Depth 5) `
                    -Headers @{ "OData-Version" = "4.0" }

                $remediations.Add([pscustomobject]@{
                    Object=$target.displayName; Relationship='addPassword'; UserId=$null
                    Result='Succeeded'; StatusCode=201; GraphCode=$null
                    GraphMessage="keyId $($added.keyId) added, expires $($added.endDateTime)"
                })
                Write-Finding "INFO" "ADD SUCCEEDED (201): keyId $($added.keyId) on $TargetBlueprintAppId, expires $($added.endDateTime). Check your SIEM/alerting pipeline now for the credential-add event."

                if ($SkipCredentialRollback) {
                    Write-Finding "MEDIUM" "ROLLBACK SKIPPED (-SkipCredentialRollback): keyId $($added.keyId) is left live on $TargetBlueprintAppId, expires $($added.endDateTime). Remove it yourself when you're done: Invoke-MgGraphRequest -Method POST -Uri 'https://graph.microsoft.com/v1.0/applications/$($target.id)/removePassword' -Body (@{keyId='$($added.keyId)'} | ConvertTo-Json) -Headers @{'OData-Version'='4.0'}"
                } else {
                    Write-Host "Waiting 10 seconds before rollback..."
                    Start-Sleep -Seconds 10

                    Invoke-MgGraphRequest -Method POST `
                        -Uri "https://graph.microsoft.com/v1.0/applications/$($target.id)/removePassword" `
                        -Body (@{ keyId = $added.keyId } | ConvertTo-Json) `
                        -Headers @{ "OData-Version" = "4.0" } | Out-Null

                    $remediations.Add([pscustomobject]@{
                        Object=$target.displayName; Relationship='removePassword'; UserId=$null
                        Result='Succeeded'; StatusCode=204; GraphCode=$null
                        GraphMessage="keyId $($added.keyId) removed (rollback)"
                    })
                    Write-Finding "INFO" "ROLLBACK SUCCEEDED (204): keyId $($added.keyId) removed from $TargetBlueprintAppId. Confirm whether your detection pipeline alerted on the add event within your expected SLA; if not, that is the finding to remediate (detection coverage gap, not a tenant vulnerability)."
                }
            } catch {
                $err = Get-GraphErrorDetail -ErrorRecord $_
                $stage = if ($added) { 'removePassword' } else { 'addPassword' }
                $remediations.Add([pscustomobject]@{
                    Object=$target.displayName; Relationship=$stage; UserId=$null
                    Result='Failed'; StatusCode=$err.StatusCode; GraphCode=$err.GraphCode
                    GraphMessage=$err.GraphMessage
                })
                Write-Finding "HIGH" "FAILED ($($err.StatusCode) $($err.GraphCode)) at $stage on ${TargetBlueprintAppId}: $($err.GraphMessage)"

                if ($added -and $added.keyId) {
                    Write-Finding "HIGH" "Test credential (keyId: $($added.keyId)) on $TargetBlueprintAppId may still be live -- attempting rollback now."
                    try {
                        Invoke-MgGraphRequest -Method POST `
                            -Uri "https://graph.microsoft.com/v1.0/applications/$($target.id)/removePassword" `
                            -Body (@{ keyId = $added.keyId } | ConvertTo-Json) `
                            -Headers @{ "OData-Version" = "4.0" } | Out-Null
                        $remediations.Add([pscustomobject]@{
                            Object=$target.displayName; Relationship='removePassword (retry)'; UserId=$null
                            Result='Succeeded'; StatusCode=204; GraphCode=$null
                            GraphMessage="keyId $($added.keyId) removed on retry after prior failure"
                        })
                        Write-Finding "INFO" "ROLLBACK SUCCEEDED ON RETRY (204): keyId $($added.keyId) removed."
                    } catch {
                        $retryErr = Get-GraphErrorDetail -ErrorRecord $_
                        $remediations.Add([pscustomobject]@{
                            Object=$target.displayName; Relationship='removePassword (retry)'; UserId=$null
                            Result='Failed'; StatusCode=$retryErr.StatusCode; GraphCode=$retryErr.GraphCode
                            GraphMessage=$retryErr.GraphMessage
                        })
                        Write-Finding "HIGH" "ROLLBACK FAILED ($($retryErr.StatusCode) $($retryErr.GraphCode)): $($retryErr.GraphMessage). Manually remove keyId $($added.keyId) from $TargetBlueprintAppId immediately."
                    }
                }
            }
        }
    }
}

# ------------------------------------------------------------------
# Summary
# ------------------------------------------------------------------
Write-Section "Summary"
$bySev = $findings | Group-Object Severity | Sort-Object { switch ($_.Name) { 'HIGH' {0} 'MEDIUM' {1} 'LOW' {2} default {3} } }
foreach ($g in $bySev) {
    Write-Host "$($g.Name): $($g.Count)" -ForegroundColor $(switch ($g.Name) { 'HIGH' {'Red'} 'MEDIUM' {'Yellow'} default {'Gray'} })
}

$findings | Format-Table -AutoSize

if ($remediations.Count -gt 0) {
    Write-Section "Actions taken this run (exact result per action)"
    $remediations | Format-Table -Property Object, Relationship, Result, StatusCode, GraphCode, GraphMessage -AutoSize -Wrap
}

# ------------------------------------------------------------------
# Export: write this run's findings and action results to a file so the
# output survives past the console (diffing between runs, SIEM ingestion,
# or just a record to attach to a ticket).
# ------------------------------------------------------------------
if (-not $OutputPath) {
    $OutputPath = Join-Path -Path (Get-Location) -ChildPath "AgentBlueprintControls_$(Get-Date -Format 'yyyyMMdd_HHmmss').json"
}

$exportObject = [pscustomobject]@{
    TenantId        = $TenantId
    RunTimestampUtc = [datetime]::UtcNow.ToString('o')
    BlueprintCount  = $blueprints.Count
    AgentIdentityCount = $agentIdentities.Count
    Findings        = $findings
    ActionsTaken    = $remediations
}

try {
    $exportObject | ConvertTo-Json -Depth 6 | Out-File -FilePath $OutputPath -Encoding utf8
    Write-Host ""
    Write-Host "Full results written to: $OutputPath" -ForegroundColor Green
} catch {
    Write-Finding "LOW" "Could not write results to ${OutputPath}: $($_.Exception.Message)"
}

# ------------------------------------------------------------------
# Next-step command samples, populated with real objects from this run
# ------------------------------------------------------------------
Write-Section "Next steps: ready-to-run commands from this run's findings"

if ($blueprints.Count -eq 0) {
    Write-Host "No blueprints were detected, so there is nothing to target with -RunCredentialAlertTest or -RemediateOwnership yet."
} else {
    # Credential-alert test: suggest the first blueprint that still has zero
    # unexpired credentials flagged, or just the first blueprint found.
    $sampleBlueprint = $blueprints | Select-Object -First 1
    Write-Host ""
    Write-Host "# Verify credential-add alerting on a real blueprint from this run:" -ForegroundColor DarkGray
    Write-Host "./Find-EntraAgentID-Log-Abuse.ps1 -TenantId $TenantId ``"
    Write-Host "    -RunCredentialAlertTest -TargetBlueprintAppId $($sampleBlueprint.appId)"

    # Ownership remediation: list every object (blueprint or agent identity)
    # that this run actually found to be missing an owner or a sponsor.
    $orphanedObjects = @($findings | Where-Object {
        $_.Area -eq 'Ownership' -and $_.Detail -match '(?i)no (technical owner|accountable sponsor)|orphaned'
    } | Select-Object -ExpandProperty Object -Unique)

    if ($orphanedObjects.Count -gt 0) {
        Write-Host ""
        Write-Host "# Objects flagged this run with a missing owner and/or sponsor:" -ForegroundColor DarkGray
        $orphanedObjects | ForEach-Object { Write-Host "#   - $_" -ForegroundColor DarkGray }
        Write-Host ""
        Write-Host "# Bind an owner/sponsor to all of them in one pass. Replace the UPNs" -ForegroundColor DarkGray
        Write-Host "# below with the accounts that should be accountable for these objects --" -ForegroundColor DarkGray
        Write-Host "# the script resolves and validates each one against this tenant itself:" -ForegroundColor DarkGray
        Write-Host "./Find-EntraAgentID-Log-Abuse.ps1 -TenantId $TenantId ``"
        Write-Host "    -RemediateOwnership ``"
        Write-Host "    -DefaultOwnerUserId '<owner-upn>@yourlabtenant.onmicrosoft.com' ``"
        Write-Host "    -DefaultSponsorUserId '<sponsor-upn>@yourlabtenant.onmicrosoft.com'"
    } else {
        Write-Host ""
        Write-Host "No ownership gaps were found this run, so -RemediateOwnership has nothing to act on."
    }
}

#./EntraAgentID-Exploit.ps1 -TenantId dbf22f42-e951-4d07-8579-1400a6f9a473 `
#>>     -RemediateOwnership `
#>>     -DefaultOwnerUserId "AppAdmin@PurpleXlab.onmicrosoft.com" `
#>>     -DefaultSponsorUserId "AppAdmin@PurpleXlab.onmicrosoft.com"


#./EntraAgentID-Exploit.ps1 -TenantId dbf22f42-e951-4d07-8579-1400a6f9a473 `
#>>     -RunCredentialAlertTest -TargetBlueprintAppId 6dc2f643-b58d-4ec8-aeeb-5fc67b50cbf2

