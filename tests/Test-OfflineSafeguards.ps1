#requires -Version 7.0
# Extract only the named functions under test. No cloud calls or endpoint operations.
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
function Get-FixtureFunction {
    param([string]$Script, [string]$Name)
    $file = Join-Path $root "scripts/$Script.ps1"
    $issues = $null
    $tree = [System.Management.Automation.Language.Parser]::ParseFile($file,[ref]$null,[ref]$issues)
    if ($issues) { throw "Cannot parse $Script" }
    $function = $tree.Find({
        param($node)
        $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq $Name
    }, $true)
    if (-not $function) { throw "Missing function $Name" }
    $function.Extent.Text
}
function Assert-Rejected {
    param([scriptblock]$Check)
    try { & $Check } catch { return }
    throw 'Unsafe fixture accepted.'
}

# Mock the isolated source-recheck block. Never load the telemetry entrypoint.
& {
    $cleanup = Get-FixtureFunction 'Invoke-SafeGigaWiperTelemetry' 'Remove-LabArtifacts'
    $start = $cleanup.IndexOf('$currentEventSources =')
    $end = $cleanup.IndexOf('Remove-EventLog -LogName $eventLogName', $start)
    $check = $cleanup.Substring($start, $end - $start)
    $check = $check.Replace("[System.Diagnostics.EventLog]::LogNameFromSourceName(`$eventSource, '.')", '($eventLogName)')
    if ($check -match 'Remove-|EventLog\]::|schtasks') { throw 'Failed to isolate the read-only source check.' }
    $gate = [scriptblock]::Create($check)
    $currentSourceExists = $true
    $currentLogExists = $true
    $eventLogName = 'fixture-log'
    $eventSource = 'fixture-source'
    $sources = @($eventSource)
    function Get-CustomEventLogSources { $sources }
    & $gate
    $sources = 'fixture-source','foreign'
    Assert-Rejected { & $gate }
    $sources = @()
    Assert-Rejected { & $gate }
}

& {
    . ([scriptblock]::Create((Get-FixtureFunction 'Remove-LabEndpoint' 'Assert-EndpointInventory')))
    $manifest = @{status='deployed';vm_name='demo';deployment_id='fixture'}
    $expectedResourceGroupId = '/subscriptions/example/resourceGroups/demo'
    $base = "$expectedResourceGroupId/providers"
    $vmId = "$base/Microsoft.Compute/virtualMachines/demo"
    $manifest.virtual_machine_id = $vmId
    $diskId = "$base/Microsoft.Compute/disks/demo-os"
    $OwnerTag = 'owner'
    $OwnerMarker = 'test'
    $DeploymentTag = 'deployment'
    $ConfirmResourceGroup = 'demo'
    $inventory = @(
        foreach ($id in @('Microsoft.Network/networkSecurityGroups/nls-gw-lab-nsg',
                          'Microsoft.Network/virtualNetworks/nls-gw-lab-vnet',
                          'Microsoft.Network/publicIPAddresses/nls-gw-lab-pip',
                          'Microsoft.Network/networkInterfaces/nls-gw-lab-nic',
                          'Microsoft.Compute/virtualMachines/demo')) {
            @{ResourceId="$base/$id";Tags=@{owner='test';deployment='fixture'}}
        }
        @{ResourceId=$diskId;ManagedBy=$vmId}
    )
    function Get-AzResource {
        [CmdletBinding()]
        param($ResourceId,$ResourceGroupName,[switch]$ExpandProperties)
        if ($ResourceId) {
            return @{ResourceId=$vmId;Properties=@{storageProfile=@{osDisk=@{managedDisk=@{id=$diskId}}}}}
        }
        $inventory
    }
    $preview = @(Assert-EndpointInventory)
    if ($preview.Count -ne 6 -or $diskId -notin $preview -or $vmId -notin $preview) {
        throw 'Preview must include the exact VM and disk in all six resource IDs.'
    }
    $inventory += @{ResourceId="$base/Other/foreign"}
    Assert-Rejected { Assert-EndpointInventory }
    $inventory = $inventory[0..4]
    Assert-Rejected { Assert-EndpointInventory }
    $manifest.status = 'planned'
    Assert-Rejected { Assert-EndpointInventory }
    $inventory = @()
    Assert-EndpointInventory
}

& {
    foreach ($name in 'Get-DetectionResponseActionCount','Assert-DetectionHasOwnershipMarker','Assert-ExistingDetectionIsOwnedAndAlertOnly') {
        . ([scriptblock]::Create((Get-FixtureFunction 'Deploy-CustomDetectionsGraph' $name)))
    }
    $ownershipMarker = 'fixture'
    $template = @{title='fixture'}
    $live = @{description='fixture'; id='demo'; detectionAction=@{alertTemplate=$template; responseActions=@()}}
    $expected = @{description='fixture'; id='demo'}
    Assert-ExistingDetectionIsOwnedAndAlertOnly 'demo' $live $expected
    Assert-Rejected { Assert-ExistingDetectionIsOwnedAndAlertOnly 'wrong' $live $expected }
    $live.description = 'other-owner'
    Assert-Rejected { Assert-ExistingDetectionIsOwnedAndAlertOnly 'demo' $live $expected }
    $live.description = 'fixture'
    foreach ($invalid in @($null, 7, @{}, @{alertTemplate=$template},
            @{alertTemplate=$template;responseActions='invalid'},
            @{alertTemplate=$template;automatedActions='invalid'},
            @{alertTemplate=$template;automatedActions=@{isolateDevice=@(@{})}})) {
        $live.detectionAction = $invalid
        Assert-Rejected { Assert-ExistingDetectionIsOwnedAndAlertOnly 'demo' $live $expected }
    }
}
& {
    . ([scriptblock]::Create((Get-FixtureFunction 'New-LabEndpoint' 'Assert-ZeroInboundRules')))
    Assert-ZeroInboundRules 0
    Assert-ZeroInboundRules ([long]0)
    foreach ($value in @($null, '', '0', $false, -1, 1)) {
        Assert-Rejected { Assert-ZeroInboundRules -Value $value }
    }
    $source = Get-Content -LiteralPath (Join-Path $root 'scripts/New-LabEndpoint.ps1') -Raw
    $start = $source.IndexOf('$imageVersionParts =')
    $end = $source.IndexOf('function Assert-ZeroInboundRules')
    if ($start -lt 0 -or $start -ge $end -or $end -gt $source.IndexOf('Import-Module')) {
        throw 'Image parsing must precede cloud and local changes.'
    }
    $parseVersion = [scriptblock]::Create($source.Substring($start, $end - $start))
    $ImageVersion = '1.2.3'
    & $parseVersion
    $ImageVersion = '1.2.9223372036854775808'
    Assert-Rejected { & $parseVersion }
}

& {
    $source = Get-FixtureFunction 'Deploy-CustomDetectionsGraph' 'Invoke-DetectionGraphRequest'
    . ([scriptblock]::Create($source.Replace('$env:GRAPH_ACCESS_TOKEN', '$null')))
    function Start-Sleep { param($Seconds) }
    function Invoke-WebRequest {
        param($Method, $Uri, $Headers, $SkipHttpErrorCheck, $MaximumRedirection, $TimeoutSec)
        $state.calls++
        if ($Method -ne 'GET') { $state.committed++ }
        if ($state.mode -eq 'lost' -or ($Method -eq 'GET' -and $state.calls -lt 3)) {
            throw 'PRIVATE-TRANSPORT'
        }
        if ($state.mode -eq 'ok') {
            return @{StatusCode=200;Content='{}';Headers=@{'request-id'='PRIVATE-HEADER'}}
        }
        return @{StatusCode=503;Content='{"error":{"message":"PRIVATE-PROVIDER"}}';Headers=@{}}
    }
    $uri = 'https://fixture.invalid/rule'
    foreach ($method in 'POST','PATCH') {
        foreach ($mode in 'lost','error') {
            $state = @{calls=0;committed=0;mode=$mode}
            $failure = ''
            try { Invoke-DetectionGraphRequest -Method $method -Uri $uri } catch { $failure = $_.Exception.Message }
            if ($state.committed -ne 1 -or $state.calls -ne 1 -or $failure -notmatch 'Reconcile' -or $failure -match 'PRIVATE') {
                throw 'A write was retried, accepted despite uncertainty or emitted unsafe diagnostics.'
            }
        }
    }
    $state = @{calls=0;committed=0;mode='ok'}
    $answer = Invoke-DetectionGraphRequest -Method GET -Uri $uri
    if ($state.calls -ne 3 -or $answer.RequestId -ne 'not-returned') { throw 'Read retry or header check failed.' }
    foreach ($name in 'Get-DetectionResponseActionCount','Get-OptionalObjectProperty','ConvertTo-UtcIsoTimestamp','New-DetectionInspection') {
        . ([scriptblock]::Create((Get-FixtureFunction 'Deploy-CustomDetectionsGraph' $name)))
    }
    $result = New-DetectionInspection @{
        id='demo';status='PRIVATE';schedule=@{frequency='PRIVATE'}
        lastRunDetails=@{status='PRIVATE';errorCode='PRIVATE';failureReason='PRIVATE'}
        detectionAction=@{alertTemplate=@{title='demo'};responseActions=@()}
    }
    if (($result | ConvertTo-Json) -match 'PRIVATE' -or $result.LastRunFailureReason -ne 'reported') {
        throw 'Scheduler diagnostics were not bounded.'
    }
}
Write-Host 'Offline source, inventory and rule-state safeguards passed.'
