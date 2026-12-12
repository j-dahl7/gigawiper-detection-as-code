[CmdletBinding()]
param([Parameter(Mandatory)][string]$KustoAssembly)
$ErrorActionPreference = 'Stop'
Add-Type -Path $KustoAssembly
$schema = '(Timestamp:datetime,DeviceId:string,DeviceName:string,RemoteIP:string,RemotePort:int,InitiatingProcessSHA1:string,InitiatingProcessSHA256:string,InitiatingProcessFolderPath:string,InitiatingProcessFileName:string,InitiatingProcessCommandLine:string,ReportId:long)'
$table = [Kusto.Language.Symbols.TableSymbol]::new('DeviceNetworkEvents', $schema, 'Documented network-event columns')
$database = [Kusto.Language.Symbols.DatabaseSymbol]::new('OfflineValidation', [Kusto.Language.Symbols.Symbol[]]@($table))
$kustoState = [Kusto.Language.GlobalState]::Default.WithDatabase($database)
$source = Get-Content -LiteralPath (Join-Path $PSScriptRoot '../hunting/gigawiper-hunts.kql') -Raw
$query = [regex]::Match($source, '(?s)// Hunt 2:.*?(?=// Hunt 3:)').Value
if (-not $query) { throw 'Network hunt was not found; no validation performed.' }
$code = [Kusto.Language.KustoCode]::ParseAndAnalyze($query, $kustoState, [Kusto.Language.Utils.CancellationToken]::new())
$diagnostics = @($code.GetDiagnostics())
if ($diagnostics.Count) {
    $diagnostics | Select-Object Code, Severity, Message | Format-Table
    throw 'The actual network hunt failed offline KQL semantic analysis.'
}
$fileSchema = '(Timestamp:datetime,DeviceId:string,DeviceName:string,ActionType:string,FolderPath:string,FileName:string,PreviousFolderPath:string,PreviousFileName:string,InitiatingProcessFileName:string,InitiatingProcessCommandLine:string,InitiatingProcessSHA256:string,ReportId:long)'
$fileTable = [Kusto.Language.Symbols.TableSymbol]::new('DeviceFileEvents', $fileSchema, 'Documented file-event columns')
$fileDatabase = [Kusto.Language.Symbols.DatabaseSymbol]::new('OfflineFiles', [Kusto.Language.Symbols.Symbol[]]@($fileTable))
$fileState = [Kusto.Language.GlobalState]::Default.WithDatabase($fileDatabase)
$fileHunt = [regex]::Match($source, '(?s)// Hunt 3:.*?(?=// Hunt 4:)').Value
if (-not $fileHunt) { throw 'Missing file hunt.' }
$fixtures = Get-Content -LiteralPath (Join-Path $PSScriptRoot '../tests/security-log-fixtures.kql') -Raw
$fileCases = $fixtures.Replace('// INSERT FILE HUNT', $fileHunt)
if ($fileCases -eq $fixtures) { throw 'Missing file fixture marker.' }
foreach ($text in @($fileHunt, $fileCases)) {
    $analysis = [Kusto.Language.KustoCode]::ParseAndAnalyze($text, $fileState, [Kusto.Language.Utils.CancellationToken]::new())
    if (@($analysis.GetDiagnostics()).Count) { throw 'File hunt or fixture failed offline binding.' }
}
Write-Host 'PASS: network and file hunts and file fixtures bind offline. No tenant query executed.'
