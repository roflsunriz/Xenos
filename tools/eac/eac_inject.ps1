param(
    [string]$Dll = 'C:\Users\UserName\Documents\unknown\b4b.dll',
    [int]$ProcessId = 0,
    [int]$PressureMB = 8192,
    [int]$TrimWaitSec = 60
)
$ErrorActionPreference = 'Stop'
$root = 'C:\Users\UserName\Documents\csharp-ue425'
$b = "$root\tools\cpuz_mapper"
$game = 'C:\Program Files (x86)\Steam\steamapps\common\Back 4 Blood'
$union = Join-Path $env:LOCALAPPDATA 'Temp\opencode\eac_pagemap.txt'

if (-not (Test-Path $Dll)) { throw "dll not found: $Dll" }
if ($ProcessId -eq 0) {
    $p = Get-Process Back4Blood -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $p) { throw 'Back4Blood not running (EAC on).' }
    $ProcessId = $p.Id
}

# fresh cpuz device
& "$b\devreload.exe" | Out-Null

# memory pressure to force live pages
$pr = Start-Process "$b\pressure.exe" -ArgumentList $PressureMB -PassThru -WindowStyle Hidden
try {
    Start-Sleep -Seconds $TrimWaitSec
    & "$b\pagemap.exe" $union | Out-Null
    if (-not (Test-Path $union)) { throw 'pagemap failed' }
    & "$b\inject.exe" $union
    $inj = $LASTEXITCODE
} finally {
    Stop-Process -Id $pr.Id -Force -ErrorAction SilentlyContinue
}

# trigger the payload by opening/closing the menu in the game
Add-Type -TypeDefinition @"
using System; using System.Runtime.InteropServices;
public class J { [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h); [DllImport("user32.dll")] public static extern bool BringWindowToTop(IntPtr h); [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h,int c); }
"@
$gp = Get-Process -Id $ProcessId -ErrorAction SilentlyContinue
if ($gp -and $gp.MainWindowHandle -ne 0) {
    [void][J]::ShowWindow($gp.MainWindowHandle, 9)
    [void][J]::BringWindowToTop($gp.MainWindowHandle)
    [void][J]::SetForegroundWindow($gp.MainWindowHandle)
    Start-Sleep -Milliseconds 600
    $w = New-Object -ComObject WScript.Shell
    $w.AppActivate($ProcessId) | Out-Null
    Start-Sleep -Milliseconds 300
    foreach ($k in '{ESC}', '{ENTER}', '{ESC}') { $w.SendKeys($k); Start-Sleep -Milliseconds 700 }
}

if ($inj -eq 0) { "EAC_INJECT_OK"; exit 0 } else { "EAC_INJECT_FAIL exit=$inj"; exit $inj }
