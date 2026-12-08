# Hosted Windows CI: observe only the candidate's own WebView2 browser.
param(
    [Parameter(Mandatory = $true)][int]$CandidatePid,
    [Parameter(Mandatory = $true)][string]$CandidatePath,
    [Parameter(Mandatory = $true)][string]$ProfilePath
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if ($env:CI -cne 'true' -or $env:GITHUB_ACTIONS -cne 'true' -or $CandidatePid -le 0) {
    throw 'Hosted CI and exact candidate PID required'
}
function Stage([string]$Name) {
    [Console]::Error.WriteLine("WEBVIEW2 STAGE: " + $Name)
    [Console]::Error.Flush()
}
Stage 'start'
function Full-Path([string]$Path) {
    if (-not [IO.Path]::IsPathRooted($Path)) { throw 'Absolute path required' }
    return [IO.Path]::GetFullPath($Path).TrimEnd([char]'\')
}
function Profile-Matches([string]$CommandLine, [string]$Root) {
    # Match the actual user-data-dir argument, not an arbitrary substring.
    $pattern = '(?:^|\s)(?:"--user-data-dir=([^"]+)"|--user-data-dir="([^"]+)"|--user-data-dir=([^\s"]+))(?=\s|$)'
    $matchesFound = [regex]::Matches($CommandLine, $pattern)
    if ($matchesFound.Count -ne 1) { return $false }
    $argument = @($matchesFound[0].Groups | Select-Object -Skip 1 |
        Where-Object { $_.Success })
    if ($argument.Count -ne 1 -or -not [IO.Path]::IsPathRooted($argument[0].Value)) {
        return $false
    }
    $actual = Full-Path $argument[0].Value
    return ($actual -ieq $Root -or $actual.StartsWith($Root + '\',
        [StringComparison]::OrdinalIgnoreCase))
}
$sample = 'C:\CI Root\profile'
if (-not (Profile-Matches 'browser --user-data-dir="C:\CI Root\profile\EBWebView"' $sample) -or
    -not (Profile-Matches 'browser "--user-data-dir=C:\CI Root\profile"' $sample) -or
    (Profile-Matches 'browser --user-data-dir="C:\CI Root\profile-other"' $sample) -or
    (Profile-Matches 'browser --other="C:\CI Root\profile"' $sample) -or
    (Profile-Matches 'browser --user-data-dir="C:\CI Root\profile" --user-data-dir=C:\other' $sample)) {
    throw 'Profile matching self-check failed'
}
$expected = Full-Path $CandidatePath
$profile = Full-Path $ProfilePath
if ([IO.Path]::GetFileName($expected) -ine 'cifleet-desktop.exe' -or
    $profile -ine (Full-Path $env:WEBVIEW2_USER_DATA_FOLDER)) {
    throw 'Unexpected candidate or profile identity'
}
function Read-Parent {
    $p = Get-CimInstance -ClassName Win32_Process -Filter "ProcessId = $CandidatePid"
    if ($null -eq $p -or -not $p.ExecutablePath -or
        (Full-Path $p.ExecutablePath) -ine $expected) {
        throw 'Candidate parent identity unavailable'
    }
    return $p
}
Stage 'parent-query'
$parent = Read-Parent
Stage 'browser-query'
$deadline = [DateTime]::UtcNow.AddSeconds(12)
$browser = $null
while ([DateTime]::UtcNow -lt $deadline) {
    $childFilter = "ParentProcessId = $CandidatePid AND Name = 'msedgewebview2.exe'"
    $children = @(Get-CimInstance -ClassName Win32_Process -Filter $childFilter)
    $owned = @($children | Where-Object {
        $_.CreationDate -ge $parent.CreationDate -and $_.ExecutablePath -and
        $_.CommandLine -and (Profile-Matches $_.CommandLine $profile) -and
        $_.CommandLine -notmatch '(?:^|\s)"?--type(?:=|\s)'
    })
    if ($owned.Count -gt 1) { throw 'Ambiguous WebView2 browser identity' }
    if ($owned.Count -eq 1) { $browser = $owned[0]; break }
    Start-Sleep -Milliseconds 300
}
if ($null -eq $browser) { throw 'No directly owned WebView2 browser matched isolated profile' }
Stage 'browser-matched'
$path = Full-Path $browser.ExecutablePath
$item = Get-Item -LiteralPath $path
if ($item.PSIsContainer -or $item.Name -ine 'msedgewebview2.exe' -or
    $item.Length -le 0 -or $item.Length -gt 536870912) {
    throw 'Unexpected observed runtime executable'
}
$info = $item.VersionInfo
$version = '{0}.{1}.{2}.{3}' -f $info.FileMajorPart, $info.FileMinorPart,
    $info.FileBuildPart, $info.FilePrivatePart
Stage 'signature-check'
$signature = Get-AuthenticodeSignature -LiteralPath $path
$signer = $signature.SignerCertificate
if ($signature.Status -ne 'Valid' -or $null -eq $signer -or
    $signer.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false) -cne 'Microsoft Corporation') {
    throw ('Observed WebView2 executable signature not accepted: ' + $signature.Status)
}
Stage 'hash-check'
$hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
Stage 'identity-recheck'
$again = Get-CimInstance -ClassName Win32_Process -Filter "ProcessId = $($browser.ProcessId)"
$parentAgain = Read-Parent
if ($null -eq $again -or $again.CreationDate -ne $browser.CreationDate -or
    $again.ParentProcessId -ne $CandidatePid -or $parentAgain.CreationDate -ne $parent.CreationDate -or
    -not $again.ExecutablePath -or (Full-Path $again.ExecutablePath) -ine $path -or
    -not (Profile-Matches $again.CommandLine $profile)) {
    throw 'Observed process identity changed during inspection'
}
# Do not print process command lines or unrelated process information.
$evidence = [ordered]@{
    candidate_pid = $CandidatePid
    browser_pid = $browser.ProcessId
    path = $path
    version = $version
    sha256 = $hash
    signature_status = [string]$signature.Status
    signer = 'Microsoft Corporation'
    signer_thumbprint = $signer.Thumbprint
    parent_and_profile_matched = $true
}
Stage 'complete'
Write-Output ('WEBVIEW2 OBSERVED RUNTIME: ' + ($evidence | ConvertTo-Json -Compress))
Write-Output 'PASS: observed candidate WebView2 browser identity'
