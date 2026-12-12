[CmdletBinding()]
param(
    [ValidateSet('Plan', 'Apply', 'Inspect')]
    [string]$Mode = 'Plan',

    [ValidateSet('All', 'Canary')]
    [string]$Scope = 'All',

    [ValidateNotNullOrEmpty()]
    [string]$DetectionPath = (Join-Path (Split-Path -Parent $PSScriptRoot) 'detections')
)

$ErrorActionPreference = 'Stop'

# Apply reads, creates, updates, and verifies rules on the generally available
# Microsoft Graph v1.0 endpoint. Microsoft Graph "What's new" lists v1.0
# custom detection rules under October 2026, new and generally available; the
# Graph changelog dates the v1.0 detectionRule methods October 12, 2026, and
# the v1.0 reference pages were published November 3, 2026. That reference
# documents the Get, Create, and Update calls and every property this script
# sends. The mapping was checked against the reference and by the offline
# suite on November 13, 2026 (offline checks only). It has not been run
# against a tenant; the July 2026 live runs used the beta endpoint.
$graphWriteBaseUri = 'https://graph.microsoft.com/v1.0/security/rules/detectionRules'

# Inspect stays on beta for one reason: lastRunDetails and
# schedule.nextRunDateTime are published only there. Microsoft states that
# run-time execution details are not exposed in v1.0, and beta marks both
# properties deprecated with a documented removal date of October 1, 2026.
# Microsoft does not support beta in production; Inspect is read-only, never
# writes, and tolerates both properties being absent or rejected.
$graphInspectBaseUri = 'https://graph.microsoft.com/beta/security/rules/detectionRules'
$ownershipMarker = 'nlzt-owner:gigawiper-detection-as-code:v1'
$allowedRootProperties = @(
    'id',
    'displayName',
    'description',
    'status',
    'queryCondition',
    'schedule',
    'detectionAction'
)

if ($Mode -ne 'Inspect' -and -not (Get-Command az -ErrorAction SilentlyContinue)) {
    throw 'Azure CLI with the Bicep CLI is required.'
}

$files = @(Get-ChildItem -LiteralPath $DetectionPath -Filter '*.bicep' | Sort-Object Name)
if ($Scope -eq 'Canary') {
    $files = @($files | Where-Object Name -Like '*canary*')
}
if ($files.Count -eq 0) {
    throw "No detection Bicep files were found under '$DetectionPath'."
}

function ConvertFrom-DetectionBicep {
    param(
        [Parameter(Mandatory)]
        [System.IO.FileInfo]$File
    )

    $compileOutput = & az bicep build --file $File.FullName --stdout --only-show-errors 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "Bicep compilation failed for $($File.Name):`n$($compileOutput -join "`n")"
    }

    $template = ($compileOutput -join "`n") | ConvertFrom-Json -Depth 100
    $resources = @(
        $template.resources.PSObject.Properties.Value |
            Where-Object type -EQ 'Microsoft.Security/detectionRules@2026-06-01-preview'
    )
    if ($resources.Count -ne 1) {
        throw "Expected one custom detection resource in $($File.Name); found $($resources.Count)."
    }

    $properties = $resources[0].properties | ConvertTo-Json -Depth 100 | ConvertFrom-Json -AsHashtable
    $unsupportedProperties = @($properties.Keys | Where-Object { $_ -notin $allowedRootProperties })
    if ($unsupportedProperties.Count -gt 0) {
        throw "Unsupported Graph root properties in $($File.Name): $($unsupportedProperties -join ', ')."
    }

    # The Microsoft Security Bicep schema requires an entity-mapping id. The
    # Graph entity-mapping schemas do not accept it, so retain the rule's root
    # id while removing only these provider-specific nested values.
    $entityMappings = $properties.detectionAction.alertTemplate.entityMappings
    if ($entityMappings) {
        foreach ($mappingType in @($entityMappings.Keys)) {
            foreach ($mapping in @($entityMappings[$mappingType])) {
                if ($mapping -is [System.Collections.IDictionary] -and $mapping.Contains('id')) {
                    $mapping.Remove('id')
                }
            }
        }
    }

    $createBody = [ordered]@{
        '@odata.type' = '#microsoft.graph.security.detectionRule'
    }
    foreach ($key in $properties.Keys) {
        $createBody[$key] = $properties[$key]
    }

    if (-not $createBody.id -or -not $createBody.displayName -or -not $createBody.status) {
        throw "Compiled custom detection in $($File.Name) is missing id, displayName, or status."
    }

    return $createBody
}

function Invoke-DetectionGraphRequest {
    param(
        [Parameter(Mandatory)]
        [ValidateSet('GET', 'POST', 'PATCH')]
        [string]$Method,

        [Parameter(Mandatory)]
        [uri]$Uri,

        [AllowNull()]
        [string]$Body,

        [int[]]$AllowedStatus = @(200)
    )

    $headers = @{
        Authorization = "Bearer $($env:GRAPH_ACCESS_TOKEN)"
        Accept = 'application/json'
    }
    $invokeParameters = @{
        Method = $Method
        Uri = $Uri
        Headers = $headers
        SkipHttpErrorCheck = $true
        MaximumRedirection = 0
        TimeoutSec = 30
    }
    if ($Body) {
        $invokeParameters.ContentType = 'application/json'
        $invokeParameters.Body = $Body
    }

    $response = $null
    # A write may already have committed when the transport fails.
    $maxAttempts = if ($Method -eq 'GET') { 4 } else { 1 }
    for ($attempt = 1; $attempt -le $maxAttempts; $attempt++) {
        try {
            $response = Invoke-WebRequest @invokeParameters
        }
        catch {
            if ($attempt -lt $maxAttempts) {
                Start-Sleep -Seconds ([math]::Min([math]::Pow(2, $attempt), 60))
                continue
            }
            throw "Microsoft Graph $Method outcome unconfirmed. Reconcile the exact rule before retrying."
        }
        $status = [int]$response.StatusCode
        if (($status -eq 429 -or $status -ge 500) -and $attempt -lt $maxAttempts) {
            $retryAfter = 0
            if ($response.Headers.'Retry-After') {
                [void][int]::TryParse([string]$response.Headers.'Retry-After', [ref]$retryAfter)
            }
            if ($retryAfter -le 0) {
                $retryAfter = [math]::Pow(2, $attempt)
            }
            Start-Sleep -Seconds ([math]::Min($retryAfter, 60))
            continue
        }
        break
    }

    if ($status -notin $AllowedStatus) {
        throw "Microsoft Graph $Method failed with HTTP $status. Reconcile the exact rule before retrying."
    }
    $parsedBody = $null
    if ($response.Content) {
        try {
            $parsedBody = $response.Content | ConvertFrom-Json -Depth 100
        }
        catch {
            if ($status -notin @(400, 404, 409)) {
                throw 'Malformed Microsoft Graph response. Reconcile the exact rule before retrying.'
            }
        }
    }

    $correlation = [guid]::Empty
    $hasId = [guid]::TryParseExact([string]$response.Headers.'request-id', 'D', [ref]$correlation)
    [pscustomobject]@{
        StatusCode = $status
        Body = $parsedBody
        RequestId = if ($hasId) { $correlation.ToString('D') } else { 'not-returned' }
    }
}

function Get-DetectionResponseActionCount {
    param(
        [AllowNull()]
        [object]$DetectionAction,
        [switch]$RequireComplete
    )

    if ($null -eq $DetectionAction -or
        ($DetectionAction -isnot [System.Collections.IDictionary] -and $DetectionAction -isnot [pscustomobject])) {
        throw 'Missing or malformed detectionAction. Refusing to assume alert-only state.'
    }
    $template = $DetectionAction.alertTemplate
    if ($null -eq $template -or ($template -isnot [System.Collections.IDictionary] -and $template -isnot [pscustomobject])) {
        throw 'Missing or malformed alert template.'
    }
    $names = if ($DetectionAction -is [System.Collections.IDictionary]) {
        @($DetectionAction.Keys)
    } else {
        @($DetectionAction.PSObject.Properties.Name)
    }
    foreach ($name in $names) {
        if ($name -notin 'alertTemplate','automatedActions','responseActions','@odata.type') {
            throw 'Unknown property in detectionAction.'
        }
    }
    $responseActions = $DetectionAction.responseActions
    $automatedActions = $DetectionAction.automatedActions
    if ($null -ne $responseActions -and $responseActions -isnot [array]) {
        throw 'Invalid responseActions collection.'
    }
    if ($RequireComplete -and (
        [string]::IsNullOrWhiteSpace($template.title) -or
        ($null -eq $automatedActions -and $null -eq $responseActions))) {
        throw 'The live detection action state is incomplete.'
    }
    $count = if ($null -eq $responseActions) { 0 } else { $responseActions.Count }
    if ($null -ne $automatedActions) {
        $actionProperties = if ($automatedActions -is [System.Collections.IDictionary]) {
            @($automatedActions.Keys | ForEach-Object {
                [pscustomobject]@{ Name = [string]$_; Value = $automatedActions[$_] }
            })
        }
        elseif ($automatedActions -is [pscustomobject]) {
            @($automatedActions.PSObject.Properties)
        }
        else {
            throw 'Microsoft Graph returned an unsupported automatedActions shape.'
        }
        foreach ($property in $actionProperties) {
            if ($property.Name -like '@*' -and $property.Name -cne '@odata.type') {
                throw 'Unknown automated action metadata.'
            }
            if ($property.Name -notlike '@*' -and $null -ne $property.Value) {
                $count += @($property.Value).Count
            }
        }
    }
    return $count
}

function Assert-DesiredDetectionIsOwnedAndAlertOnly {
    param(
        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$Rule
    )

    if ([string]$Rule.description -cne $ownershipMarker) {
        throw "Desired rule '$($Rule.id)' is missing the exact ownership marker."
    }
    $responseActionCount = Get-DetectionResponseActionCount -DetectionAction $Rule.detectionAction
    if ($responseActionCount -gt 0) {
        throw "Desired rule '$($Rule.id)' contains $responseActionCount response action(s). Refusing any tenant mutation."
    }
}

function Assert-DetectionHasOwnershipMarker {
    param(
        [Parameter(Mandatory)]
        [string]$RuleId,

        [Parameter(Mandatory)]
        [object]$Rule
    )

    if ($Rule.id -isnot [string] -or $Rule.id -cne $RuleId) { throw 'Missing or mismatched live rule ID.' }
    if ([string]$Rule.description -cne $ownershipMarker) {
        throw "Exact-ID collision for '$RuleId': the existing rule does not carry this lab's ownership marker."
    }
}

function Assert-ExistingDetectionIsOwnedAndAlertOnly {
    param(
        [Parameter(Mandatory)]
        [string]$RuleId,

        [Parameter(Mandatory)]
        [object]$Rule,

        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$Expected
    )

    if ([string]$Expected.description -cne $ownershipMarker) {
        throw "Desired rule '$RuleId' is missing the exact ownership marker. Refusing any tenant mutation."
    }
    Assert-DetectionHasOwnershipMarker -RuleId $RuleId -Rule $Rule
    $responseActionCount = Get-DetectionResponseActionCount -DetectionAction $Rule.detectionAction -RequireComplete
    if ($responseActionCount -gt 0) {
        throw "Existing rule '$RuleId' has $responseActionCount response action(s). Refusing to modify an armed rule."
    }
}

function ConvertTo-UtcIsoTimestamp {
    param(
        [AllowNull()]
        [object]$Value
    )

    if ($null -eq $Value -or [string]::IsNullOrWhiteSpace([string]$Value)) {
        return ''
    }

    try {
        return ([DateTimeOffset]$Value).ToUniversalTime().ToString(
            'o',
            [Globalization.CultureInfo]::InvariantCulture
        )
    }
    catch {
        throw 'Microsoft Graph returned an invalid scheduler timestamp.'
    }
}

function Get-OptionalObjectProperty {
    param(
        [AllowNull()]
        [object]$InputObject,

        [Parameter(Mandatory)]
        [string]$Name
    )

    if ($null -eq $InputObject) {
        return $null
    }
    if ($InputObject -is [System.Collections.IDictionary]) {
        if ($InputObject.Contains($Name)) {
            return $InputObject[$Name]
        }
        return $null
    }

    $property = $InputObject.PSObject.Properties[$Name]
    if ($null -eq $property) {
        return $null
    }
    return $property.Value
}

function New-DetectionInspection {
    param(
        [Parameter(Mandatory)]
        [object]$Rule
    )

    $schedule = Get-OptionalObjectProperty -InputObject $Rule -Name 'schedule'
    $lastRunDetails = Get-OptionalObjectProperty -InputObject $Rule -Name 'lastRunDetails'
    $status = [string](Get-OptionalObjectProperty -InputObject $Rule -Name 'status')
    $frequency = [string](Get-OptionalObjectProperty -InputObject $schedule -Name 'frequency')
    $lastStatus = [string](Get-OptionalObjectProperty -InputObject $lastRunDetails -Name 'status')
    $hasError = Get-OptionalObjectProperty -InputObject $lastRunDetails -Name 'errorCode'
    $hasFailure = Get-OptionalObjectProperty -InputObject $lastRunDetails -Name 'failureReason'
    [pscustomobject][ordered]@{
        Id = [string](Get-OptionalObjectProperty -InputObject $Rule -Name 'id')
        Status = if ($status -in @('enabled','disabled','')) { $status } else { 'unknown' }
        Frequency = if ($frequency -cmatch '^PT[0-9]{1,3}[HM]\z') { $frequency } else { 'unknown' }
        NextRunDateTime = ConvertTo-UtcIsoTimestamp -Value (
            Get-OptionalObjectProperty -InputObject $schedule -Name 'nextRunDateTime'
        )
        LastRunStatus = if ($lastStatus -in @('success','succeeded','failed','running','')) { $lastStatus } else { 'unknown' }
        LastRunDateTime = ConvertTo-UtcIsoTimestamp -Value (
            Get-OptionalObjectProperty -InputObject $lastRunDetails -Name 'lastRunDateTime'
        )
        LastRunErrorCode = if ($hasError) { 'reported' } else { '' }
        LastRunFailureReason = if ($hasFailure) { 'reported' } else { '' }
        ResponseActionCount = Get-DetectionResponseActionCount -DetectionAction (
            Get-OptionalObjectProperty -InputObject $Rule -Name 'detectionAction'
        ) -RequireComplete
    }
}

function Assert-DetectionMatches {
    param(
        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$Expected,

        [Parameter(Mandatory)]
        [object]$Actual
    )

    $normalizeQuery = {
        param([string]$Query)
        return ($Query -replace "`r`n", "`n").TrimEnd()
    }
    $checks = [ordered]@{
        id = [string]$Actual.id
        displayName = [string]$Actual.displayName
        description = [string]$Actual.description
        status = [string]$Actual.status
        queryText = & $normalizeQuery ([string]$Actual.queryCondition.queryText)
        frequency = [string]$Actual.schedule.frequency
        alertTitle = [string]$Actual.detectionAction.alertTemplate.title
        alertDescription = [string]$Actual.detectionAction.alertTemplate.description
        alertSeverity = [string]$Actual.detectionAction.alertTemplate.severity
    }
    $expectedChecks = [ordered]@{
        id = [string]$Expected.id
        displayName = [string]$Expected.displayName
        description = [string]$Expected.description
        status = [string]$Expected.status
        queryText = & $normalizeQuery ([string]$Expected.queryCondition.queryText)
        frequency = [string]$Expected.schedule.frequency
        alertTitle = [string]$Expected.detectionAction.alertTemplate.title
        alertDescription = [string]$Expected.detectionAction.alertTemplate.description
        alertSeverity = [string]$Expected.detectionAction.alertTemplate.severity
    }

    foreach ($key in $expectedChecks.Keys) {
        if ($checks[$key] -cne $expectedChecks[$key]) {
            throw "Verification mismatch for rule '$($Expected.id)' property '$key'."
        }
    }

    $getMitreFingerprints = {
        param([object[]]$Tactics)

        @(
            $Tactics | ForEach-Object {
                $tactic = ([string]$_.tactic).Trim().ToUpperInvariant()
                $_.techniques | ForEach-Object {
                    $technique = ([string]$_.technique).Trim().ToUpperInvariant()
                    $subTechniques = @(
                        $_.subTechniques |
                            Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) } |
                            ForEach-Object { ([string]$_).Trim().ToUpperInvariant() }
                    )

                    # Graph can canonicalize T1053.005 into technique T1053 plus
                    # subTechniques [T1053.005]. Treat those forms as equivalent.
                    if ($subTechniques.Count -gt 0) {
                        $subTechniques | ForEach-Object { "$tactic/$_" }
                    }
                    elseif ($technique) {
                        "$tactic/$technique"
                    }
                }
            } |
                Sort-Object -Unique
        )
    }
    $expectedTechniques = & $getMitreFingerprints @($Expected.detectionAction.alertTemplate.tactics)
    $actualTechniques = & $getMitreFingerprints @($Actual.detectionAction.alertTemplate.tactics)
    if (($expectedTechniques -join '|') -cne ($actualTechniques -join '|')) {
        throw "Verification mismatch for rule '$($Expected.id)' MITRE tactics or techniques."
    }

    $expectedHostColumns = @($Expected.detectionAction.alertTemplate.entityMappings.hosts.deviceIdColumn | Sort-Object)
    $actualHostColumns = @($Actual.detectionAction.alertTemplate.entityMappings.hosts.deviceIdColumn | Sort-Object)
    if (($expectedHostColumns -join '|') -cne ($actualHostColumns -join '|')) {
        throw "Verification mismatch for rule '$($Expected.id)' host entity mapping."
    }
    $responseActionCount = Get-DetectionResponseActionCount -DetectionAction $Actual.detectionAction -RequireComplete
    if ($responseActionCount -gt 0) {
        throw "Rule '$($Expected.id)' has $responseActionCount response action(s) after deployment; the lab requires alert-only rules."
    }
}

if ($Mode -eq 'Inspect') {
    if ([string]::IsNullOrWhiteSpace($env:GRAPH_ACCESS_TOKEN)) {
        throw 'Set GRAPH_ACCESS_TOKEN to an app-only token containing CustomDetection.Read.All or CustomDetection.ReadWrite.All.'
    }

    $ruleIds = @(
        foreach ($file in $files) {
            $content = Get-Content -LiteralPath $file.FullName -Raw
            $match = [regex]::Match(
                $content,
                "(?ms)resource\s+\w+\s+'Microsoft\.Security/detectionRules@2026-06-01-preview'\s*=\s*\{\s*id:\s*'([^']+)'"
            )
            if (-not $match.Success) {
                throw "Unable to extract the exact custom-detection ID from $($file.Name)."
            }

            $ruleId = $match.Groups[1].Value
            if ($ruleId -notmatch '^nls-gw-[a-z0-9-]+$') {
                throw "Refusing to inspect unexpected rule ID '$ruleId'."
            }
            $ruleId
        }
    )
    if (($ruleIds | Sort-Object -Unique).Count -ne $ruleIds.Count) {
        throw 'Custom-detection inspection IDs are not unique.'
    }

    $inspectionResults = @(
        foreach ($ruleId in $ruleIds) {
            $ruleUri = '{0}/{1}?$select=id,description,status,schedule,lastRunDetails,detectionAction' -f `
                $graphInspectBaseUri, [uri]::EscapeDataString($ruleId)
            $response = Invoke-DetectionGraphRequest `
                -Method GET `
                -Uri $ruleUri `
                -AllowedStatus @(200, 400, 404)
            if ($response.StatusCode -eq 400) {
                # lastRunDetails is deprecated and scheduled for removal. Keep
                # its current evidence fields when available, but retry using
                # only durable metadata when Graph no longer accepts it.
                $ruleUri = '{0}/{1}?$select=id,description,status,schedule,detectionAction' -f `
                    $graphInspectBaseUri, [uri]::EscapeDataString($ruleId)
                $response = Invoke-DetectionGraphRequest `
                    -Method GET `
                    -Uri $ruleUri `
                    -AllowedStatus @(200, 404)
            }
            if ($response.StatusCode -eq 404) {
                throw "Exact custom-detection rule '$ruleId' was not found."
            }
            Assert-DetectionHasOwnershipMarker -RuleId $ruleId -Rule $response.Body
            New-DetectionInspection -Rule $response.Body
        }
    )

    $inspectionResults | ConvertTo-Json -Depth 5
    if ($env:GITHUB_STEP_SUMMARY) {
        @(
            '### Custom-detection scheduler inspection',
            '',
            '| Rule ID | Status | Frequency | Next run | Last-run status | Last run | Error | Failure | Response actions |',
            '|---|---|---|---|---|---|---|---|---:|'
        ) | Add-Content -LiteralPath $env:GITHUB_STEP_SUMMARY
        foreach ($result in $inspectionResults) {
            $failure = ([string]$result.LastRunFailureReason).Replace('|', '\|')
            "| ``$($result.Id)`` | $($result.Status) | $($result.Frequency) | $($result.NextRunDateTime) | $($result.LastRunStatus) | $($result.LastRunDateTime) | $($result.LastRunErrorCode) | $failure | $($result.ResponseActionCount) |" |
                Add-Content -LiteralPath $env:GITHUB_STEP_SUMMARY
        }
    }
    return
}

$compiledRules = @($files | ForEach-Object { ConvertFrom-DetectionBicep -File $_ })
if (@($compiledRules.id | Sort-Object -Unique).Count -ne $compiledRules.Count) {
    throw 'Compiled custom detection IDs are not unique.'
}

function Get-LatestOwnedAlertOnlyDetection {
    param(
        [Parameter(Mandatory)]
        [string]$RuleId,

        [Parameter(Mandatory)]
        [uri]$RuleUri,

        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$Expected
    )

    $latest = Invoke-DetectionGraphRequest -Method GET -Uri $RuleUri -AllowedStatus @(200, 404)
    if ($latest.StatusCode -ne 200) {
        throw "Rule '$RuleId' disappeared immediately before update. Refusing to recreate it through PATCH."
    }
    Assert-ExistingDetectionIsOwnedAndAlertOnly `
        -RuleId $RuleId `
        -Rule $latest.Body `
        -Expected $Expected
    return $latest.Body
}
foreach ($rule in $compiledRules) {
    Assert-DesiredDetectionIsOwnedAndAlertOnly -Rule $rule
}

if ($Mode -eq 'Plan') {
    $compiledRules |
        ForEach-Object {
            [pscustomobject]@{
                RuleId = $_.id
                DisplayName = $_.displayName
                DesiredStatus = $_.status
                Operation = 'plan-only'
            }
        } |
        Format-Table -AutoSize
    Write-Host "Planned $($compiledRules.Count) rule(s). No Microsoft Graph request was made."
    return
}

if ([string]::IsNullOrWhiteSpace($env:GRAPH_ACCESS_TOKEN)) {
    throw 'Set GRAPH_ACCESS_TOKEN to an app-only token containing CustomDetection.ReadWrite.All.'
}

# Preflight every target before the first mutation. Repeat the checks at write time.
$targets = @{}
$outcomes = [ordered]@{}
foreach ($rule in $compiledRules) {
    $targets[$rule.id] = '{0}/{1}' -f $graphWriteBaseUri, [uri]::EscapeDataString([string]$rule.id)
    $outcomes[$rule.id] = [pscustomobject]@{
        RuleId = $rule.id
        Operation = 'not-started'
        HttpStatus = $null
        VerifiedStatus = $null
        ResponseActions = $null
        LastModified = $null
        RequestId = $null
    }
}
try {
    foreach ($rule in $compiledRules) {
        $outcome = $outcomes[$rule.id]
        $outcome.Operation = 'checking'
        $current = Invoke-DetectionGraphRequest -Method GET -Uri $targets[$rule.id] -AllowedStatus @(200, 404)
        if ($current.StatusCode -eq 200) {
            Assert-ExistingDetectionIsOwnedAndAlertOnly -RuleId $rule.id -Rule $current.Body -Expected $rule
        }
        $outcome.Operation = 'checked-no-write'
    }
    foreach ($rule in $compiledRules) {
        $outcome = $outcomes[$rule.id]
        $outcome.Operation = 'applying'
        $ruleUri = $targets[$rule.id]
        $existing = Invoke-DetectionGraphRequest -Method GET -Uri $ruleUri -AllowedStatus @(200, 404)
        if ($existing.StatusCode -eq 200) {
            Assert-ExistingDetectionIsOwnedAndAlertOnly `
                -RuleId $rule.id `
                -Rule $existing.Body `
                -Expected $rule
        }

        if ($existing.StatusCode -eq 404) {
            $createJson = $rule | ConvertTo-Json -Depth 100 -Compress
            $write = Invoke-DetectionGraphRequest -Method POST -Uri $graphWriteBaseUri -Body $createJson -AllowedStatus @(201, 409)
            if ($write.StatusCode -eq 409) {
                $raceCheck = Invoke-DetectionGraphRequest -Method GET -Uri $ruleUri -AllowedStatus @(200, 404)
                if ($raceCheck.StatusCode -ne 200) {
                    throw "Rule '$($rule.id)' conflicted by name, title, or ID, but its stable ID is still absent. Refusing to adopt another rule."
                }
                Assert-ExistingDetectionIsOwnedAndAlertOnly `
                    -RuleId $rule.id `
                    -Rule $raceCheck.Body `
                    -Expected $rule
                $updateBody = [ordered]@{}
                foreach ($key in @('displayName', 'description', 'status', 'queryCondition', 'schedule', 'detectionAction')) {
                    if ($rule.Contains($key)) {
                        $updateBody[$key] = $rule[$key]
                    }
                }
                $updateJson = $updateBody | ConvertTo-Json -Depth 100 -Compress
                $null = Get-LatestOwnedAlertOnlyDetection `
                    -RuleId $rule.id `
                    -RuleUri $ruleUri `
                    -Expected $rule
                $write = Invoke-DetectionGraphRequest -Method PATCH -Uri $ruleUri -Body $updateJson -AllowedStatus @(200)
                $operation = 'updated-after-conflict'
            }
            else {
                $operation = 'created'
            }
        }
        else {
            $updateBody = [ordered]@{}
            foreach ($key in @('displayName', 'description', 'status', 'queryCondition', 'schedule', 'detectionAction')) {
                if ($rule.Contains($key)) {
                    $updateBody[$key] = $rule[$key]
                }
            }
            $updateJson = $updateBody | ConvertTo-Json -Depth 100 -Compress
            $null = Get-LatestOwnedAlertOnlyDetection `
                -RuleId $rule.id `
                -RuleUri $ruleUri `
                -Expected $rule
            $write = Invoke-DetectionGraphRequest -Method PATCH -Uri $ruleUri -Body $updateJson -AllowedStatus @(200)
            $operation = 'updated'
        }

        $outcome.HttpStatus = $write.StatusCode
        $outcome.RequestId = if ($write.RequestId) { $write.RequestId } else { 'not-returned' }
        $verified = Invoke-DetectionGraphRequest -Method GET -Uri $ruleUri -AllowedStatus @(200)
        Assert-DetectionMatches -Expected $rule -Actual $verified.Body

        $outcome.Operation = $operation
        $outcome.VerifiedStatus = $verified.Body.status
        $outcome.ResponseActions = Get-DetectionResponseActionCount -DetectionAction $verified.Body.detectionAction -RequireComplete
        $outcome.LastModified = ConvertTo-UtcIsoTimestamp -Value $verified.Body.lastModifiedDateTime
    }
}
catch {
    $outcome.Operation = if ($outcome.Operation -eq 'checking') { 'preflight-failed' } else { 'apply-unconfirmed' }
    throw
}
finally {
    $results = @($outcomes.Values)
    $results | Format-Table -AutoSize | Out-Host
    if ($env:GITHUB_STEP_SUMMARY) {
        @(
            '### Custom-detection preview fallback',
            '',
            '| Rule ID | Operation | HTTP | Final status | Response actions | Last modified | Request ID |',
            '|---|---|---:|---|---:|---|---|'
        ) | Add-Content -LiteralPath $env:GITHUB_STEP_SUMMARY
        foreach ($result in $results) {
            "| ``$($result.RuleId)`` | $($result.Operation) | $($result.HttpStatus) | $($result.VerifiedStatus) | $($result.ResponseActions) | $($result.LastModified) | ``$($result.RequestId)`` |" |
                Add-Content -LiteralPath $env:GITHUB_STEP_SUMMARY
        }
    }
}
Write-Host "Applied and verified $($results.Count) custom detection rule(s) through Microsoft Graph v1.0."
