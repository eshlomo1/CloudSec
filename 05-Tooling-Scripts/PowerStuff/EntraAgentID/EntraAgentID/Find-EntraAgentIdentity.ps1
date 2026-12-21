<#
.SYNOPSIS
    Finds Microsoft Entra agent identities and inventories related directory objects.

.DESCRIPTION
    Connects to Microsoft Graph using read-only delegated permissions. By
    default, scans the tenant for all agent identities. Optionally, search by
    the agent identity object ID (-AgentId) or a display-name substring
    (-DisplayName). The HTML report details agent identities, their blueprints
    and blueprint principals, linked agent users, permissions, credentials,
    owners, sponsors, memberships, related directory objects, and rule-based
    risk and gap findings. The report uses an overview tab and one tab per agent.

.EXAMPLE
    .\Find-EntraAgentIdentity.ps1

    Scans the tenant, writes EntraAgentIdentityReport.html to the current
    directory, and opens the report in the default browser.

.EXAMPLE
    .\Find-EntraAgentIdentity.ps1 -AgentId '00000000-0000-0000-0000-000000000000'

.EXAMPLE
    .\Find-EntraAgentIdentity.ps1 -DisplayName 'Finance Agent' -OutputPath .\agent-report.html

.NOTES
    Requires Microsoft.Graph.Authentication. Graph delegated scopes requested:
    AgentIdentity.Read.All, AgentIdentityBlueprintPrincipal.Read.All,
    Application.Read.All, and Directory.Read.All.
#>
[CmdletBinding()]
param(
    [Parameter()]
    [string] $AgentId,

    [Parameter()]
    [string] $DisplayName,

    [Parameter()]
    [string] $TenantId,

    [Parameter()]
    [string] $OutputPath
)

$ErrorActionPreference = 'Stop'
$script:InventoryProgressPercent = 0
$script:InventoryProgressStatus = 'Starting'
$script:CurrentAgentLabel = 'Preparing inventory'

function Set-InventoryProgress {
    param(
        [Parameter(Mandatory)]
        [string] $Status,

        [Parameter(Mandatory)]
        [ValidateRange(0, 100)]
        [int] $PercentComplete
    )

    $script:InventoryProgressStatus = $Status
    $script:InventoryProgressPercent = $PercentComplete
    Write-Progress -Id 90 -Activity 'Entra agent identity inventory' -Status $Status -PercentComplete $PercentComplete
}

if (-not (Get-Module -ListAvailable -Name Microsoft.Graph.Authentication)) {
    throw 'Microsoft.Graph.Authentication is required. Install it with: Install-Module Microsoft.Graph.Authentication -Scope CurrentUser'
}

Import-Module Microsoft.Graph.Authentication

$scopes = @(
    'AgentIdentity.Read.All',
    'AgentIdentityBlueprintPrincipal.Read.All',
    'Application.Read.All',
    'Directory.Read.All'
)

$connectParameters = @{
    Scopes    = $scopes
    NoWelcome = $true
}
if (-not [string]::IsNullOrWhiteSpace($TenantId)) {
    $connectParameters.TenantId = $TenantId
}

Set-InventoryProgress -Status 'Connecting to Microsoft Graph' -PercentComplete 0
Connect-MgGraph @connectParameters
Set-InventoryProgress -Status 'Connected to Microsoft Graph' -PercentComplete 3

function Get-GraphCollection {
    param(
        [Parameter(Mandatory)]
        [string] $Uri
    )

    $items = [System.Collections.Generic.List[object]]::new()
    $nextUri = $Uri
    $pageNumber = 0

    while ($nextUri) {
        $pageNumber++
        $requestUri = [uri]$nextUri
        Write-Progress -Id 90 -Activity 'Entra agent identity inventory' -Status "$script:InventoryProgressStatus | GET $($requestUri.AbsolutePath), page $pageNumber" -PercentComplete $script:InventoryProgressPercent

        $requestParameters = @{
            Method = 'GET'
            Uri    = $nextUri
        }
        $response = Invoke-MgGraphRequest @requestParameters
        foreach ($item in $response.value) {
            if ($null -eq $item) {
                Write-Warning "Microsoft Graph returned a null item for '$nextUri'; skipping it."
                continue
            }
            $items.Add($item)
        }
        $nextUri = $response.'@odata.nextLink'
    }

    return $items.ToArray()
}

function ConvertTo-DirectoryObjectSummary {
    param(
        [Parameter(Mandatory)]
        [object] $Object
    )

    $summary = [ordered]@{}
    foreach ($property in @(
        '@odata.type',
        'id',
        'displayName',
        'appId',
        'appDisplayName',
        'userPrincipalName',
        'appDescription',
        'appOwnerOrganizationId',
        'appRoleAssignmentRequired',
        'accountEnabled',
        'agentIdentityBlueprintId',
        'createdByAppId',
        'createdDateTime',
        'disabledByMicrosoftStatus',
        'servicePrincipalType',
        'tags',
        'managerApplications',
        'identityParentId',
        'mail',
        'userType',
        'department',
        'jobTitle',
        'assignedLicenses',
        'assignedPlans',
        'licenseAssignmentStates',
        'customSecurityAttributes',
        'groupTypes',
        'securityEnabled',
        'description',
        'resourceAppId',
        'principalId',
        'principalDisplayName',
        'principalType',
        'appRoleId',
        'permissionType',
        'scopes',
        'consentType',
        'scope',
        'clientId',
        'isEnabled',
        'restrictions',
        'applicationRestrictions',
        'keyId',
        'customKeyIdentifier',
        'hint',
        'type',
        'usage',
        'startDateTime',
        'endDateTime',
        'issuer',
        'subject',
        'audiences',
        'name',
        'appRoles',
        'publishedPermissionScopes',
        'requiredResourceAccess',
        'inheritablePermissions',
        'api',
        'web',
        'optionalClaims',
        'info',
        'identifierUris',
        'uniqueName',
        'publisherDomain',
        'verifiedPublisher',
        'signInAudience'
    )) {
        if ($Object -is [System.Collections.IDictionary]) {
            if ($Object.Contains($property)) {
                $summary[$property] = $Object[$property]
            }
        }
        elseif ($Object.PSObject.Properties[$property]) {
            $summary[$property] = $Object.PSObject.Properties[$property].Value
        }
    }

    return [pscustomobject]$summary
}

function Get-ObjectProperty {
    param(
        [Parameter(Mandatory)]
        [object] $Object,

        [Parameter(Mandatory)]
        [string] $Name
    )

    if ($Object -is [System.Collections.IDictionary]) {
        return $Object[$Name]
    }

    $property = $Object.PSObject.Properties[$Name]
    if ($property) {
        return $property.Value
    }

    return $null
}

function Get-ServicePrincipalComponents {
    param(
        [Parameter(Mandatory)]
        [string] $ServicePrincipalId,

        [switch] $IncludeTransitiveMemberships,

        [switch] $IncludeAppManagementPolicies
    )

    $relationships = [ordered]@{
        Owners                    = 'owners'
        Sponsors                  = 'sponsors'
        DirectMemberships         = 'memberOf'
        CreatedObjects            = 'createdObjects'
        OwnedObjects              = 'ownedObjects'
        AppRoleAssignments        = 'appRoleAssignments'
        AssignedPrincipals        = 'appRoleAssignedTo'
        DelegatedPermissionGrants = 'oauth2PermissionGrants'
    }
    if ($IncludeTransitiveMemberships) {
        $relationships.TransitiveMemberships = 'transitiveMemberOf'
    }
    if ($IncludeAppManagementPolicies) {
        $relationships.AppManagementPolicies = 'appManagementPolicies'
    }

    $components = [ordered]@{}
    foreach ($relationship in $relationships.GetEnumerator()) {
        Set-InventoryProgress -Status "$script:CurrentAgentLabel | $($relationship.Key)" -PercentComplete $script:InventoryProgressPercent
        $uri = "https://graph.microsoft.com/v1.0/servicePrincipals/$ServicePrincipalId/$($relationship.Value)?`$top=100"
        $objects = Get-GraphCollection -Uri $uri
        $components[$relationship.Key] = @(
            $objects | ForEach-Object { ConvertTo-DirectoryObjectSummary -Object $_ }
        )
    }

    return [pscustomobject]$components
}

$select = 'id,appId,displayName,accountEnabled,agentIdentityBlueprintId,createdByAppId,createdDateTime,disabledByMicrosoftStatus,servicePrincipalType,tags,managerApplications'
$agentCollectionUri = "https://graph.microsoft.com/v1.0/servicePrincipals/microsoft.graph.agentIdentity?`$select=$select&`$top=100"

Set-InventoryProgress -Status 'Discovering agent identities' -PercentComplete 5
if (-not [string]::IsNullOrWhiteSpace($AgentId)) {
    $agentUri = "https://graph.microsoft.com/v1.0/servicePrincipals/${AgentId}?`$select=$select"
    Set-InventoryProgress -Status 'Fetching the requested agent identity' -PercentComplete 5
    $agents = @(Invoke-MgGraphRequest -Method GET -Uri $agentUri)
    if ($agents[0].'@odata.type' -and $agents[0].'@odata.type' -ne '#microsoft.graph.agentIdentity') {
        throw "Directory object '$AgentId' exists, but it is not an Entra agent identity."
    }
}
else {
    $agents = Get-GraphCollection -Uri $agentCollectionUri
    if (-not [string]::IsNullOrWhiteSpace($DisplayName)) {
        $agents = @($agents | Where-Object { $_.displayName -like "*$DisplayName*" })
    }
}

$agentUserSelect = 'id,displayName,userPrincipalName,mail,accountEnabled,createdDateTime,identityParentId,userType,department,jobTitle,assignedLicenses,assignedPlans,licenseAssignmentStates'
$allAgentUsers = @()
if ($agents.Count -gt 0) {
    Set-InventoryProgress -Status "Found $($agents.Count) agent identities; loading agent users" -PercentComplete 10
    $allAgentUsers = Get-GraphCollection -Uri "https://graph.microsoft.com/v1.0/users/microsoft.graph.agentUser?`$select=$agentUserSelect&`$top=100"
}

$agentTotal = @($agents).Count
$agentIndex = 0
$reports = foreach ($agent in $agents) {
    $agentIndex++
    $agentPercent = 15 + (($agentIndex - 1) / [math]::Max($agentTotal, 1) * 75)
    $script:CurrentAgentLabel = "Agent $agentIndex of $agentTotal`: $($agent.displayName)"
    Set-InventoryProgress -Status "$script:CurrentAgentLabel | Preparing related objects" -PercentComplete $agentPercent

    $blueprint = $null
    $blueprintComponents = [ordered]@{
        Owners                       = @()
        Sponsors                     = @()
        KeyCredentials               = @()
        PasswordCredentials          = @()
        FederatedIdentityCredentials = @()
        InheritablePermissions       = @()
        AppManagementPolicies        = @()
    }
    $blueprintPrincipal = $null
    $blueprintPrincipalComponents = $null

    if ($agent.agentIdentityBlueprintId) {
        $blueprintFilter = [uri]::EscapeDataString("appId eq '$($agent.agentIdentityBlueprintId)'")
        $blueprintSelect = 'id,appId,displayName,description,createdDateTime,createdByAppId,disabledByMicrosoftStatus,signInAudience,tags,requiredResourceAccess,appRoles,api,web,optionalClaims,info,managerApplications,publisherDomain,verifiedPublisher,identifierUris,uniqueName,keyCredentials,passwordCredentials'
        $blueprintUri = "https://graph.microsoft.com/v1.0/applications?`$filter=$blueprintFilter&`$select=$blueprintSelect"
        $blueprintResults = @(Get-GraphCollection -Uri $blueprintUri)
        if ($blueprintResults.Count -gt 0) {
            $blueprint = ConvertTo-DirectoryObjectSummary -Object $blueprintResults[0]

            foreach ($credentialType in @('keyCredentials', 'passwordCredentials')) {
                $credentials = Get-ObjectProperty -Object $blueprintResults[0] -Name $credentialType
                $blueprintComponents[$credentialType] = @(
                    foreach ($credential in $credentials) {
                        if ($null -ne $credential) {
                            ConvertTo-DirectoryObjectSummary -Object $credential
                        }
                    }
                )
            }

            $blueprintRelationships = [ordered]@{
                Owners                       = 'owners'
                Sponsors                     = 'sponsors'
                FederatedIdentityCredentials = 'federatedIdentityCredentials'
                InheritablePermissions       = 'inheritablePermissions'
                AppManagementPolicies        = 'appManagementPolicies'
            }
            foreach ($relationship in $blueprintRelationships.GetEnumerator()) {
                Set-InventoryProgress -Status "$script:CurrentAgentLabel | Blueprint: $($relationship.Key)" -PercentComplete $agentPercent
                if ($relationship.Key -eq 'InheritablePermissions') {
                    $uri = "https://graph.microsoft.com/v1.0/applications/$($blueprint.id)/microsoft.graph.agentIdentityBlueprint/inheritablePermissions"
                }
                else {
                    $uri = "https://graph.microsoft.com/v1.0/applications/$($blueprint.id)/$($relationship.Value)?`$top=100"
                }
                $objects = Get-GraphCollection -Uri $uri
                $blueprintComponents[$relationship.Key] = @(
                    $objects | ForEach-Object { ConvertTo-DirectoryObjectSummary -Object $_ }
                )
            }
        }

        $principalSelect = 'id,appId,displayName,accountEnabled,appRoleAssignmentRequired,createdByAppId,disabledByMicrosoftStatus,servicePrincipalType,signInAudience,tags'
        $principalUri = "https://graph.microsoft.com/v1.0/servicePrincipals/microsoft.graph.agentIdentityBlueprintPrincipal?`$filter=$blueprintFilter&`$select=$principalSelect&`$top=100"
        $principalResults = @(Get-GraphCollection -Uri $principalUri)
        if ($principalResults.Count -gt 0) {
            $blueprintPrincipal = ConvertTo-DirectoryObjectSummary -Object $principalResults[0]
            $blueprintPrincipalComponents = Get-ServicePrincipalComponents -ServicePrincipalId $blueprintPrincipal.id -IncludeAppManagementPolicies
        }
    }

    $agentUsers = @(
        $allAgentUsers | Where-Object { $_.identityParentId -eq $agent.id }
    )
    $agentUserReports = foreach ($agentUser in $agentUsers) {
        $userComponents = [ordered]@{}
        $userRelationships = [ordered]@{
            Sponsors               = 'sponsors'
            DirectMemberships      = 'memberOf'
            TransitiveMemberships  = 'transitiveMemberOf'
            OwnedObjects           = 'ownedObjects'
        }
        foreach ($relationship in $userRelationships.GetEnumerator()) {
            Set-InventoryProgress -Status "$script:CurrentAgentLabel | Agent user: $($relationship.Key)" -PercentComplete $agentPercent
            $uri = "https://graph.microsoft.com/v1.0/users/$($agentUser.id)/$($relationship.Value)?`$top=100"
            $objects = Get-GraphCollection -Uri $uri
            $userComponents[$relationship.Key] = @(
                $objects | ForEach-Object { ConvertTo-DirectoryObjectSummary -Object $_ }
            )
        }

        [pscustomobject]@{
            User       = ConvertTo-DirectoryObjectSummary -Object $agentUser
            Components = [pscustomobject]$userComponents
        }
    }
    $agentUserReportList = @($agentUserReports)

    [pscustomobject]@{
        Agent                        = ConvertTo-DirectoryObjectSummary -Object $agent
        Blueprint                    = $blueprint
        BlueprintComponents          = [pscustomobject]$blueprintComponents
        BlueprintPrincipal           = $blueprintPrincipal
        BlueprintPrincipalComponents = $blueprintPrincipalComponents
        AgentUsers                   = $agentUserReportList
        Components                   = Get-ServicePrincipalComponents -ServicePrincipalId $agent.id -IncludeTransitiveMemberships
    }

    $agentPercent = 15 + ($agentIndex / [math]::Max($agentTotal, 1) * 75)
    Set-InventoryProgress -Status "Finished $script:CurrentAgentLabel" -PercentComplete $agentPercent
}

Set-InventoryProgress -Status 'Evaluating findings and preparing the HTML report' -PercentComplete 92
foreach ($report in @($reports)) {
    $findings = [System.Collections.Generic.List[object]]::new()

    $disabledStatus = $report.Agent.disabledByMicrosoftStatus
    if (-not [string]::IsNullOrWhiteSpace($disabledStatus) -and $disabledStatus -ne 'NotDisabled') {
        $findings.Add([pscustomobject]@{
            Level  = 'risk'
            Title  = 'Disabled by Microsoft'
            Detail = "Microsoft reports this identity as disabled: $disabledStatus."
        })
    }

    if (@($report.Components.Sponsors).Count -eq 0) {
        $findings.Add([pscustomobject]@{
            Level  = 'gap'
            Title  = 'No sponsor listed'
            Detail = 'No sponsor was returned for this agent identity. Sponsorship provides business accountability for the agent lifecycle.'
        })
    }
    if (@($report.Components.Owners).Count -eq 0) {
        $findings.Add([pscustomobject]@{
            Level  = 'gap'
            Title  = 'No technical owner listed'
            Detail = 'No owner was returned for this agent identity. Owners are optional, but provide technical administration and recovery coverage.'
        })
    }
    if ([string]::IsNullOrWhiteSpace($report.Agent.agentIdentityBlueprintId)) {
        $findings.Add([pscustomobject]@{
            Level  = 'gap'
            Title  = 'Blueprint link missing'
            Detail = 'The agent identity has no agentIdentityBlueprintId value.'
        })
    }
    elseif ($null -eq $report.Blueprint) {
        $findings.Add([pscustomobject]@{
            Level  = 'gap'
            Title  = 'Blueprint not resolved'
            Detail = 'The linked blueprint was not returned by Microsoft Graph.'
        })
    }
    elseif ($null -eq $report.BlueprintPrincipal) {
        $findings.Add([pscustomobject]@{
            Level  = 'gap'
            Title  = 'Blueprint principal not found'
            Detail = 'No tenant-local blueprint principal was returned for the linked blueprint.'
        })
    }

    $credentials = @($report.BlueprintComponents.KeyCredentials) + @($report.BlueprintComponents.PasswordCredentials)
    foreach ($credential in $credentials) {
        if ([string]::IsNullOrWhiteSpace($credential.endDateTime)) {
            continue
        }

        $expiresAt = [datetimeoffset]$credential.endDateTime
        $credentialName = if ([string]::IsNullOrWhiteSpace($credential.displayName)) {
            $credential.keyId
        }
        else {
            $credential.displayName
        }

        if ($expiresAt -lt [datetimeoffset]::UtcNow) {
            $findings.Add([pscustomobject]@{
                Level  = 'risk'
                Title  = 'Blueprint credential expired'
                Detail = "Credential '$credentialName' expired on $($expiresAt.ToString('u'))."
            })
        }
        elseif ($expiresAt -le [datetimeoffset]::UtcNow.AddDays(30)) {
            $findings.Add([pscustomobject]@{
                Level  = 'warning'
                Title  = 'Blueprint credential expiring soon'
                Detail = "Credential '$credentialName' expires on $($expiresAt.ToString('u'))."
            })
        }
    }

    $report | Add-Member -MemberType NoteProperty -Name Findings -Value @($findings.ToArray())
}

$reportList = @($reports)

if ([string]::IsNullOrWhiteSpace($OutputPath)) {
    $OutputPath = Join-Path -Path (Get-Location) -ChildPath 'EntraAgentIdentityReport.html'
}

function ConvertTo-HtmlText {
    param(
        [AllowNull()]
        [object] $Value
    )

    if ($null -eq $Value) {
        return '-'
    }

    if ($Value -is [array]) {
        $Value = $Value -join ', '
    }

    return [System.Net.WebUtility]::HtmlEncode([string]$Value)
}

function ConvertTo-HtmlValue {
    param(
        [AllowNull()]
        [object] $Value
    )

    if ($null -eq $Value) {
        return '-'
    }

    if ($Value -is [string] -or $Value.GetType().IsValueType) {
        return ConvertTo-HtmlText $Value
    }

    $jsonValue = ConvertTo-Json -InputObject $Value -Depth 15 -Compress
    return "<pre>$(ConvertTo-HtmlText $jsonValue)</pre>"
}

function ConvertTo-HtmlTable {
    param(
        [AllowNull()]
        [object[]] $Items
    )

    $rows = @($Items | Where-Object { $null -ne $_ })
    if ($rows.Count -eq 0) {
        return '<p class="empty">No related objects found.</p>'
    }

    $propertyNames = [System.Collections.Generic.List[string]]::new()
    foreach ($row in $rows) {
        if ($row -is [System.Collections.IDictionary]) {
            $rowPropertyNames = $row.Keys
        }
        else {
            $rowPropertyNames = $row.PSObject.Properties.Name
        }

        foreach ($propertyName in $rowPropertyNames) {
            if ($propertyNames -notcontains $propertyName) {
                $propertyNames.Add($propertyName)
            }
        }
    }

    $headers = foreach ($propertyName in $propertyNames) {
        "<th>$(ConvertTo-HtmlText $propertyName)</th>"
    }
    $tableRows = foreach ($row in $rows) {
        $cells = foreach ($propertyName in $propertyNames) {
            $value = Get-ObjectProperty -Object $row -Name $propertyName
            "<td>$(ConvertTo-HtmlValue $value)</td>"
        }
        "<tr>$($cells -join '')</tr>"
    }

    return "<table><thead><tr>$($headers -join '')</tr></thead><tbody>$($tableRows -join [Environment]::NewLine)</tbody></table>"
}

$tabButtons = [System.Collections.Generic.List[string]]::new()
$tabButtons.Add('<button type="button" id="overview-tab" class="tab-button active" role="tab" aria-selected="true" aria-controls="overview-panel" data-target="overview-panel">Overview</button>')
$overviewRows = [System.Collections.Generic.List[string]]::new()
$reportSections = [System.Collections.Generic.List[string]]::new()
$totalRedFindings = 0
$totalWarnings = 0

for ($index = 0; $index -lt $reportList.Count; $index++) {
    $report = $reportList[$index]
    $panelId = "agent-panel-$index"
    $tabId = "agent-tab-$index"
    $redFindings = @($report.Findings | Where-Object { $_.Level -in @('risk', 'gap') })
    $warningFindings = @($report.Findings | Where-Object { $_.Level -eq 'warning' })
    $totalRedFindings += $redFindings.Count
    $totalWarnings += $warningFindings.Count

    $tabButtons.Add("<button type=`"button`" id=`"$tabId`" class=`"tab-button`" role=`"tab`" aria-selected=`"false`" aria-controls=`"$panelId`" data-target=`"$panelId`">$(ConvertTo-HtmlText $report.Agent.DisplayName)<span class=`"tab-count`">$($redFindings.Count)</span></button>")

    $openButton = "<button type=`"button`" class=`"tab-link`" data-target=`"$panelId`">Open details</button>"
    $riskBadge = if ($redFindings.Count -gt 0) {
        "<span class=`"badge badge-danger`">$($redFindings.Count) risk/gap</span>"
    }
    else {
        '<span class="badge badge-clear">No red flags</span>'
    }
    $warningBadge = if ($warningFindings.Count -gt 0) {
        "<span class=`"badge badge-warning`">$($warningFindings.Count) review</span>"
    }
    else {
        '<span class="badge badge-neutral">0 review</span>'
    }
    $overviewRows.Add("<tr><td>$(ConvertTo-HtmlText $report.Agent.DisplayName)</td><td>$(ConvertTo-HtmlText $report.Agent.Id)</td><td>$(ConvertTo-HtmlText $report.Agent.AccountEnabled)</td><td>$riskBadge</td><td>$warningBadge</td><td>$openButton</td></tr>")

    $section = [System.Collections.Generic.List[string]]::new()
    $section.Add("<section id=`"$panelId`" class=`"tab-panel agent-panel`" role=`"tabpanel`" aria-labelledby=`"$tabId`" hidden>")
    $section.Add("<h2>$(ConvertTo-HtmlText $report.Agent.DisplayName) - $(ConvertTo-HtmlText $report.Agent.Id)</h2>")
    $section.Add('<h3>Risks and gaps</h3>')
    if ($report.Findings.Count -eq 0) {
        $section.Add('<div class="finding finding-clear"><strong>No red risks or gaps identified.</strong><p>This only reflects the checks included in this report; it is not a full security assessment.</p></div>')
    }
    else {
        foreach ($finding in $report.Findings) {
            $levelLabel = switch ($finding.Level) {
                'risk' { 'Risk' }
                'gap' { 'Gap' }
                'warning' { 'Review' }
                default { 'Info' }
            }
            $section.Add("<article class=`"finding finding-$($finding.Level)`"><strong>$levelLabel`: $(ConvertTo-HtmlText $finding.Title)</strong><p>$(ConvertTo-HtmlText $finding.Detail)</p></article>")
        }
    }

    $section.Add('<h3>Agent identity</h3>')
    $section.Add((ConvertTo-HtmlTable -Items @($report.Agent)))
    $section.Add('<h3>Agent identity blueprint</h3>')
    $section.Add((ConvertTo-HtmlTable -Items @($report.Blueprint)))

    $section.Add('<h3>Blueprint subcomponents</h3>')
    foreach ($component in $report.BlueprintComponents.PSObject.Properties) {
        $componentItems = @($component.Value)
        $section.Add("<h4>$(ConvertTo-HtmlText $component.Name) ($($componentItems.Count))</h4>")
        $section.Add((ConvertTo-HtmlTable -Items $componentItems))
    }

    $section.Add('<h3>Blueprint principal</h3>')
    $section.Add((ConvertTo-HtmlTable -Items @($report.BlueprintPrincipal)))
    if ($report.BlueprintPrincipalComponents) {
        $section.Add('<h4>Blueprint principal relationships</h4>')
        foreach ($component in $report.BlueprintPrincipalComponents.PSObject.Properties) {
            $componentItems = @($component.Value)
            $section.Add("<h5>$(ConvertTo-HtmlText $component.Name) ($($componentItems.Count))</h5>")
            $section.Add((ConvertTo-HtmlTable -Items $componentItems))
        }
    }

    $section.Add('<h3>Associated agent users</h3>')
    foreach ($agentUserReport in $report.AgentUsers) {
        $section.Add("<h4>$(ConvertTo-HtmlText $agentUserReport.User.DisplayName) - $(ConvertTo-HtmlText $agentUserReport.User.Id)</h4>")
        $section.Add((ConvertTo-HtmlTable -Items @($agentUserReport.User)))
        foreach ($component in $agentUserReport.Components.PSObject.Properties) {
            $componentItems = @($component.Value)
            $section.Add("<h5>$(ConvertTo-HtmlText $component.Name) ($($componentItems.Count))</h5>")
            $section.Add((ConvertTo-HtmlTable -Items $componentItems))
        }
    }
    if (@($report.AgentUsers).Count -eq 0) {
        $section.Add('<p class="empty">No associated agent user accounts found.</p>')
    }

    $section.Add('<h3>Agent identity relationships</h3>')
    foreach ($component in $report.Components.PSObject.Properties) {
        $componentItems = @($component.Value)
        $section.Add("<h4>$(ConvertTo-HtmlText $component.Name) ($($componentItems.Count))</h4>")
        $section.Add((ConvertTo-HtmlTable -Items $componentItems))
    }
    $section.Add('</section>')
    $reportSections.Add($section -join [Environment]::NewLine)
}

$overviewRowsHtml = if ($overviewRows.Count -gt 0) {
    $overviewRows -join [Environment]::NewLine
}
else {
    '<tr><td colspan="6">No Entra agent identities found.</td></tr>'
}
$overviewPanel = @"
<section id="overview-panel" class="tab-panel" role="tabpanel" aria-labelledby="overview-tab">
    <div class="summary-cards">
        <div class="summary-card"><span class="summary-value">$($reportList.Count)</span><span>Agents</span></div>
        <div class="summary-card summary-card-danger"><span class="summary-value">$totalRedFindings</span><span>Risks and gaps</span></div>
        <div class="summary-card summary-card-warning"><span class="summary-value">$totalWarnings</span><span>Items to review</span></div>
    </div>
    <div class="finding finding-warning"><strong>Assessment coverage</strong><p>This report checks identity configuration, ownership and sponsorship, blueprint relationships, and credential expiry. It does not collect sign-in or audit logs, verify log retention/configuration, assess Conditional Access effectiveness, or evaluate access reviews. A clean result means no issues were found by these checks, not that the tenant is fully secure.</p></div>
    <h2>Agent summary</h2>
    <table>
        <thead><tr><th>Agent</th><th>Object ID</th><th>Enabled</th><th>Risks and gaps</th><th>Review</th><th>Details</th></tr></thead>
        <tbody>
            $overviewRowsHtml
        </tbody>
    </table>
</section>
"@

$generatedAt = ConvertTo-HtmlText (Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz')
$agentCount = $reportList.Count
$html = @"
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Entra Agent Identity Report</title>
    <style>
        body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; margin: 2rem auto; max-width: 1400px; padding: 0 1rem; color: #24292f; }
        h1, h2, h3 { color: #1f4e79; }
        h4, h5 { margin-bottom: 0.5rem; }
        table { border-collapse: collapse; margin-bottom: 1.25rem; width: 100%; }
        th, td { border: 1px solid #d0d7de; padding: 0.6rem; text-align: left; vertical-align: top; }
        th { background: #f6f8fa; }
        tr:nth-child(even) { background: #f6f8fa; }
        pre { background: #f6f8fa; border-radius: 4px; margin: 0; overflow-wrap: anywhere; white-space: pre-wrap; }
        .empty { color: #57606a; font-style: italic; }
        .tabs { display: flex; gap: 0.4rem; overflow-x: auto; border-bottom: 1px solid #d0d7de; margin: 1.5rem 0; padding-bottom: 0.5rem; }
        .tab-button, .tab-link { background: #f6f8fa; border: 1px solid #d0d7de; border-radius: 6px; color: #24292f; cursor: pointer; font: inherit; padding: 0.55rem 0.8rem; }
        .tab-button { align-items: center; display: inline-flex; gap: 0.5rem; white-space: nowrap; }
        .tab-button.active { background: #1f4e79; border-color: #1f4e79; color: #fff; }
        .tab-count { background: #ffebe9; border-radius: 999px; color: #a40e26; font-size: 0.8rem; font-weight: 700; min-width: 1.4rem; padding: 0.1rem 0.35rem; text-align: center; }
        .tab-button:focus-visible, .tab-link:focus-visible { outline: 3px solid #0969da; outline-offset: 2px; }
        .tab-link { background: #fff; color: #0969da; }
        .tab-panel[hidden] { display: none; }
        .summary-cards { display: grid; gap: 0.8rem; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); margin: 1rem 0; }
        .summary-card { background: #ddf4ff; border: 1px solid #80ccff; border-radius: 8px; display: flex; flex-direction: column; padding: 1rem; }
        .summary-card-danger { background: #ffebe9; border-color: #ff8182; color: #a40e26; }
        .summary-card-warning { background: #fff8c5; border-color: #d4a72c; color: #7d4e00; }
        .summary-value { font-size: 1.7rem; font-weight: 700; }
        .badge { border-radius: 999px; display: inline-block; font-size: 0.85rem; font-weight: 600; padding: 0.2rem 0.55rem; white-space: nowrap; }
        .badge-danger { background: #ffebe9; color: #a40e26; }
        .badge-warning, .finding-warning { background: #fff8c5; color: #7d4e00; }
        .badge-clear, .finding-clear { background: #dafbe1; color: #116329; }
        .badge-neutral { background: #f6f8fa; color: #57606a; }
        .finding { border-left: 5px solid #d4a72c; border-radius: 4px; margin: 0.7rem 0; padding: 0.7rem 1rem; }
        .finding p { margin: 0.35rem 0 0; }
        .finding-risk, .finding-gap { background: #ffebe9; border-left-color: #cf222e; color: #82071e; }
        .finding-clear { border-left-color: #1a7f37; }
        .agent-panel { border-top: 3px solid #1f4e79; padding-top: 1rem; }
        @media (max-width: 700px) { body { margin: 1rem auto; } th, td { padding: 0.4rem; } }
    </style>
</head>
<body>
    <h1>Entra Agent Identity Report</h1>
    <p>Generated: $generatedAt | Agent identities found: $agentCount</p>
    <p>Includes identity configuration, permissions, credential metadata, policies, and linked directory objects. Credential entries do not include secret or private-key material.</p>
    <nav class="tabs" role="tablist" aria-label="Agent report tabs">
        $($tabButtons -join [Environment]::NewLine + '        ')
    </nav>
    <main>
        $overviewPanel
        $($reportSections -join [Environment]::NewLine)
    </main>
    <script>
        document.addEventListener("click", function (event) {
            const control = event.target.closest("[data-target]");
            if (!control) return;

            const targetId = control.getAttribute("data-target");
            document.querySelectorAll(".tab-panel").forEach(function (panel) {
                panel.hidden = panel.id !== targetId;
            });
            document.querySelectorAll(".tab-button").forEach(function (button) {
                const active = button.getAttribute("data-target") === targetId;
                button.classList.toggle("active", active);
                button.setAttribute("aria-selected", active ? "true" : "false");
            });
        });
    </script>
</body>
</html>
"@

Set-Content -Path $OutputPath -Value $html -Encoding utf8
Write-Host "HTML report saved to $OutputPath"
Set-InventoryProgress -Status 'Opening the HTML report' -PercentComplete 100
Invoke-Item -LiteralPath $OutputPath
Write-Progress -Id 90 -Completed
