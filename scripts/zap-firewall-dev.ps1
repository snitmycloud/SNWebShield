<#
.SYNOPSIS
  DEVELOPMENT ONLY (Windows): blocks the java.exe of ZAP's OWN pinned Java (Eclipse Temurin 21) from making ANY direct
  outbound network connection.

.DESCRIPTION
  SNWebShield forces all ZAP traffic through its local egress proxy (127.0.0.1), which only ever contacts the scan's one
  verified host at its one pinned IP. This rule is the second, independent layer: even if ZAP (or an add-on) ignored the proxy
  setting, Windows would refuse its connections. The ZAP self-test reads this rule and keeps the engine OFF unless it exists,
  is enabled, blocks outbound, and names exactly the pinned java.exe.

  What it does:   creates ONE Windows Firewall rule named "SNWebShield-ZAP-dev-block":
                    Direction Outbound, Action Block, Program = the pinned java.exe, all profiles, any remote address.
  What it does NOT do:  it does not touch your Oracle JDK 23 or any other Java, any other rule or program, does not change
                    firewall settings, and does not open anything. The path below is ZAP's private Java, used by nothing
                    else. Traffic to this computer's own loopback address (the proxy) is not filtered by Windows Firewall
                    rules; the self-test verifies the proxy path still works after the rule exists.
  Undo:           scripts\zap-firewall-dev-undo.ps1

  Run this yourself from an ELEVATED (administrator) PowerShell. Preview first with -WhatIf.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File scripts\zap-firewall-dev.ps1 -WhatIf
  powershell -ExecutionPolicy Bypass -File scripts\zap-firewall-dev.ps1
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
  # Where install_zap.py put ZAP's pinned Java. Change only if you installed it elsewhere (ZAP_DIR).
  [string]$ProgramPath = (Join-Path $env:USERPROFILE "SNWebShield-Private\engines\temurin-21.0.13.1_2-jre\bin\java.exe")
)

$ErrorActionPreference = "Stop"
$RuleName = "SNWebShield-ZAP-dev-block"

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  Write-Error "Run this from an elevated (Administrator) PowerShell."
  exit 1
}
if (-not (Test-Path -LiteralPath $ProgramPath -PathType Leaf)) {
  Write-Error "ZAP's java.exe was not found at: $ProgramPath  (run backend\tools\install_zap.py first, or pass -ProgramPath)"
  exit 1
}
$ProgramPath = (Resolve-Path -LiteralPath $ProgramPath).Path
if ($ProgramPath -notlike "*\SNWebShield-Private\engines\temurin-*\bin\java.exe") {
  Write-Error "Refusing: $ProgramPath is not ZAP's private pinned Java. This script never blocks a system-wide Java."
  exit 1
}

$existing = Get-NetFirewallRule -DisplayName $RuleName -ErrorAction SilentlyContinue
if ($existing) {
  Write-Host "The rule '$RuleName' already exists:"
  $existing | Get-NetFirewallApplicationFilter | Format-List Program
  Write-Host "Nothing changed. Run zap-firewall-dev-undo.ps1 first if you want to recreate it."
  exit 0
}

if ($PSCmdlet.ShouldProcess($ProgramPath, "Create outbound BLOCK rule '$RuleName'")) {
  New-NetFirewallRule -DisplayName $RuleName `
    -Description "SNWebShield development: blocks ZAP's private pinned java.exe from direct network access. Its traffic must go through the local egress proxy. Remove with scripts\zap-firewall-dev-undo.ps1" `
    -Direction Outbound -Action Block -Program $ProgramPath -Profile Any -Enabled True | Out-Null
  Write-Host "Created rule '$RuleName' for $ProgramPath"
  Get-NetFirewallRule -DisplayName $RuleName | Format-List DisplayName, Enabled, Direction, Action, Profile
  Write-Host "Next: from backend\, run  .\.venv\Scripts\python.exe -m app.services.zap_selftest  (the firewall check should now pass)."
}
