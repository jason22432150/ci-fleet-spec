# Hosted Windows native UI Automation: read-only, local child window only.
# This verifies rendered WebView2 text, NOT runtime IPC/CSP enforcement.
# No browser debug endpoint, injected script, network or app modification.
param(
    [Parameter(Mandatory = $true)][int]$ProcessId,
    [Parameter(Mandatory = $true)][long]$WindowHandle
)
$ErrorActionPreference = 'Stop'
if ($env:CI -cne 'true' -or $env:GITHUB_ACTIONS -cne 'true') {
    throw 'Hosted GitHub Actions CI only'
}
if ($ProcessId -le 0 -or $WindowHandle -le 0) {
    throw 'Invalid target process or window'
}
Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes
$root = [System.Windows.Automation.AutomationElement]::FromHandle([IntPtr]$WindowHandle)
if ($null -eq $root -or $root.Current.ProcessId -ne $ProcessId -or
    $root.Current.Name -cne 'CI Fleet — 離線診斷') {
    throw 'UI Automation target is not the exact candidate main window'
}
$expected = @(
    '系統總覽',
    '即時狀態未知',
    '尚未匯入診斷資料',
    '桌面唯讀橋接 v1（非 Controller）'
)
$deadline = [DateTime]::UtcNow.AddSeconds(25)
$lastCount = 0
while ([DateTime]::UtcNow -lt $deadline) {
    # Re-evaluate the child window; reject handle reuse or unexpected owner.
    if ($root.Current.ProcessId -ne $ProcessId) {
        throw 'UI Automation window ownership changed'
    }
    try {
        $elements = $root.FindAll(
            [System.Windows.Automation.TreeScope]::Descendants,
            [System.Windows.Automation.Condition]::TrueCondition)
        if ($elements.Count -gt 4096) {
            throw 'Unexpectedly large accessibility tree'
        }
        $lastCount = $elements.Count
        $names = New-Object 'System.Collections.Generic.List[string]'
        foreach ($element in $elements) {
            $name = $element.Current.Name
            if (-not [string]::IsNullOrEmpty($name)) {
                $names.Add($name)
            }
        }
        $visible = [string]::Join([Environment]::NewLine, $names)
        $complete = $true
        foreach ($label in $expected) {
            if (-not $visible.Contains($label)) {
                $complete = $false
                break
            }
        }
        if ($complete) {
            Write-Output 'PASS: Windows WebView2 offline accessibility content'
            exit 0
        }
    } catch [System.Runtime.InteropServices.COMException] {
        # Transient accessibility tree update: retry without weakening checks.
    }
    Start-Sleep -Milliseconds 350
}
throw "WebView2 accessibility text not confirmed (nodes=$lastCount)"
