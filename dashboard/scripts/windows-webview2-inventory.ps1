# Hosted Windows CI only. Read installation evidence without launching a driver,
# opening a listener, downloading software or changing machine configuration.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if ($env:CI -cne 'true' -or $env:GITHUB_ACTIONS -cne 'true' -or
    $env:RUNNER_OS -cne 'Windows' -or $env:RUNNER_ARCH -cne 'X64') {
    throw 'Hosted Windows x64 CI only'
}

function Version-Key([string]$Value) {
    if ($Value -notmatch '^\d+\.\d+\.\d+\.\d+$' -or $Value -eq '0.0.0.0') {
        return $null
    }
    return ($Value.Split('.')[0..2] -join '.')
}

# A compatible version is not an approval to run the executable.
if ((Version-Key '140.0.1234.5') -cne '140.0.1234' -or
    (Version-Key '140.0.1234.9') -cne '140.0.1234' -or
    (Version-Key '140.0.1235.5') -ceq (Version-Key '140.0.1234.5') -or
    $null -ne (Version-Key '0.0.0.0') -or
    $null -ne (Version-Key '140.0.1234') -or
    $null -ne (Version-Key '140.0.1234.5 extra')) {
    throw 'Version comparison regression'
}
Write-Output 'PASS: WebView2 inventory version comparison self-check'

function File-Evidence([string]$Path, [string]$ExpectedName) {
    $item = Get-Item -LiteralPath $Path -ErrorAction Stop
    if ($item.PSIsContainer -or $item.Name -ine $ExpectedName -or
        $item.Length -le 0 -or $item.Length -gt 536870912) {
        throw 'Unexpected executable inventory candidate'
    }
    $info = $item.VersionInfo
    $version = '{0}.{1}.{2}.{3}' -f $info.FileMajorPart, $info.FileMinorPart,
        $info.FileBuildPart, $info.FilePrivatePart
    $hash = (Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash
    $signature = Get-AuthenticodeSignature -LiteralPath $item.FullName
    $signer = $signature.SignerCertificate
    $name = $null
    $thumbprint = $null
    if ($null -ne $signer) {
        $name = $signer.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
        $thumbprint = $signer.Thumbprint
    }
    return [pscustomobject]@{
        path = $item.FullName
        version = $version
        sha256 = $hash
        signature_status = [string]$signature.Status
        signer = $name
        signer_thumbprint = $thumbprint
        valid_microsoft_signature = ($signature.Status -eq 'Valid' -and $name -ceq 'Microsoft Corporation')
    }
}

# Microsoft documents these two registry values for Evergreen detection.
$client = '{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}'
$keys = @(
    "HKLM:\SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\$client",
    "HKCU:\Software\Microsoft\EdgeUpdate\Clients\$client"
)
$registered = @(
    foreach ($key in $keys) {
        if (Test-Path -LiteralPath $key) {
            $value = Get-ItemProperty -LiteralPath $key
            $pv = $value.PSObject.Properties['pv']
            if ($null -ne $pv -and $null -ne (Version-Key ([string]$pv.Value))) {
                [pscustomobject]@{ registry = $key; version = [string]$pv.Value }
            }
        }
    }
)
# Conventional installation paths are a discovery heuristic, not proof
# that the candidate loaded a particular executable.
$roots = @(
    [Environment]::GetFolderPath('ProgramFilesX86'),
    [Environment]::GetFolderPath('ProgramFiles'),
    [Environment]::GetFolderPath('LocalApplicationData')
) | Where-Object { $_ } | Select-Object -Unique
$runtimePaths = @(
    foreach ($root in $roots) {
        foreach ($registration in $registered) {
            $candidate = Join-Path $root ("Microsoft\EdgeWebView\Application\" +
                $registration.version + "\msedgewebview2.exe")
            if (Test-Path -LiteralPath $candidate -PathType Leaf) { $candidate }
        }
    }
) | Select-Object -Unique
$runtimes = @(
    foreach ($candidate in $runtimePaths) {
        File-Evidence $candidate 'msedgewebview2.exe'
    }
)

# Hosted-image candidates only. No PATH executable is invoked.
$driverPaths = @(
    if ($env:EDGEWEBDRIVER -and
        [IO.Path]::IsPathRooted($env:EDGEWEBDRIVER)) {
        $candidate = Join-Path $env:EDGEWEBDRIVER 'msedgedriver.exe'
        if (Test-Path -LiteralPath $candidate -PathType Leaf) { $candidate }
    }
    Get-Command msedgedriver.exe -CommandType Application -All -ErrorAction SilentlyContinue |
        ForEach-Object { $_.Source }
) | Where-Object { $_ -and [IO.Path]::IsPathRooted($_) } | Select-Object -Unique
$drivers = @(
    foreach ($candidate in $driverPaths) {
        File-Evidence $candidate 'msedgedriver.exe'
    }
)
$pairs = @(
    foreach ($runtime in $runtimes) {
        foreach ($driver in $drivers) {
            $runtimeKey = Version-Key $runtime.version
            if ($null -ne $runtimeKey -and $runtimeKey -ceq (Version-Key $driver.version)) {
                [pscustomobject]@{ runtime = $runtime.version; driver = $driver.version;
                    runtime_sha256 = $runtime.sha256; driver_sha256 = $driver.sha256 }
            }
        }
    }
)
$result = [ordered]@{
    registered = $registered
    runtime_candidates = $runtimes
    driver_candidates = $drivers
    matching_version_candidates = $pairs
    actual_loaded_runtime_verified = $false
    driver_provenance_approved = $false
    driver_launched = $false
    runtime_ipc_csp_verified = $false
}
Write-Output ('WEBVIEW2 INVENTORY: ' + ($result | ConvertTo-Json -Depth 6 -Compress))
Write-Output 'PASS: read-only Windows inventory collected; runtime security remains unverified'
