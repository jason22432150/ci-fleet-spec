# Guard Windows PowerShell command binding before expensive native builds.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if ($env:CI -cne 'true' -or $env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_OS -cne 'Windows') {
    throw 'Hosted Windows CI only'
}
function Assert-CimFilters([System.Management.Automation.Language.Ast]$Ast, [int]$ExpectedCount) {
    $calls = @($Ast.FindAll({
        param($node)
        $node -is [System.Management.Automation.Language.CommandAst] -and
            $node.GetCommandName() -eq 'Get-CimInstance'
    }, $true))
    if ($calls.Count -ne $ExpectedCount) { throw 'Unexpected CIM call count' }
    foreach ($call in $calls) {
        $elements = $call.CommandElements
        $count = 0
        for ($index = 1; $index -lt $elements.Count; $index++) {
            $element = $elements[$index]
            if ($element -is [System.Management.Automation.Language.CommandParameterAst] -and
                $element.ParameterName -eq 'Filter') {
                $count++
                if ($null -eq $element.Argument) {
                    if (($index + 1) -ge $elements.Count -or
                        $elements[$index + 1] -is [System.Management.Automation.Language.CommandParameterAst]) {
                        throw 'CIM Filter has no argument'
                    }
                }
            }
        }
        if ($count -ne 1) { throw 'CIM call must have exactly one Filter' }
    }
}
function Parse-Source([string]$Source) {
    $tokens = $null
    $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseInput($Source, [ref]$tokens, [ref]$errors)
    if ($errors.Count -ne 0) { throw 'PowerShell source parse error' }
    return $ast
}
$positive = 'Get-CimInstance -ClassName Win32_Process -Filter $childFilter'
Assert-CimFilters (Parse-Source $positive) 1
# R31 was syntactically parseable, but Filter lost its argument at the newline.
$negative = "Get-CimInstance -ClassName Win32_Process -Filter" + [Environment]::NewLine + "'ProcessId = 1'"
$rejected = $false
try {
    Assert-CimFilters (Parse-Source $negative) 1
} catch {
    if ($_.Exception.Message -ne 'CIM Filter has no argument') { throw }
    $rejected = $true
}
if (-not $rejected) { throw 'R31 missing-argument regression not rejected' }
$source = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'windows-webview2-observed-runtime.ps1') -Raw
$sourceAst = Parse-Source $source
Assert-CimFilters $sourceAst 0
$parent = @($sourceAst.FindAll({
    param($node)
    $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
        $node.Name -eq 'Read-Parent'
}, $true))
if ($parent.Count -ne 1) { throw 'Missing unique parent identity function' }
Assert-CimFilters $parent[0] 0
$parentSource = $parent[0].Extent.Text
foreach ($required in @('GetProcessById($CandidatePid)', 'MainModule.FileName', 'StartTime.ToUniversalTime()', 'HasExited', 'Dispose()')) {
    if (-not $parentSource.Contains($required)) { throw 'Native parent identity guard missing' }
}
$browserQuery = @($sourceAst.FindAll({
    param($node)
    $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
        $node.Name -eq 'Read-BrowserRecords'
}, $true))
if ($browserQuery.Count -ne 1) { throw 'Missing unique browser query function' }
$browserSource = $browserQuery[0].Extent.Text
foreach ($required in @('ManagementObjectSearcher', 'ParentProcessId = $ParentId',
    "Name = 'msedgewebview2.exe'", 'ProcessId = $BrowserId', 'FromSeconds(8)',
    'ManagementDateTimeConverter', 'ToUniversalTime()', '$row.Dispose()', '$rows.Dispose()', '$searcher.Dispose()')) {
    if (-not $browserSource.Contains($required)) { throw 'Local WMI browser identity guard missing' }
}
$readCalls = @($sourceAst.FindAll({
    param($node)
    $node -is [System.Management.Automation.Language.CommandAst] -and
        $node.GetCommandName() -eq 'Read-BrowserRecords'
}, $true))
if ($readCalls.Count -ne 2) { throw 'Expected browser discovery and recheck' }
Write-Output 'PASS: direct WMI browser lookup policy regression'
Write-Output 'PASS: direct local parent lookup policy regression'
Write-Output 'PASS: Windows observed runtime CIM Filter binding regression'
