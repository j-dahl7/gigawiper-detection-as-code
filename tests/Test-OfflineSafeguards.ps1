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
    Assert-EndpointInventory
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
    foreach ($invalid in @($null, 7, @{}, @{alertTemplate=$template},
            @{alertTemplate=$template;responseActions='invalid'},
            @{alertTemplate=$template;automatedActions='invalid'},
            @{alertTemplate=$template;automatedActions=@{isolateDevice=@(@{})}})) {
        $live.detectionAction = $invalid
        Assert-Rejected { Assert-ExistingDetectionIsOwnedAndAlertOnly 'demo' $live $expected }
    }
}
Write-Host 'Offline source, inventory and rule-state safeguards passed.'
