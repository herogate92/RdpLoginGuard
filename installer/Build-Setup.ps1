#Requires -Version 5.1
[CmdletBinding()]
param([string]$Output = (Join-Path (Split-Path $PSScriptRoot -Parent) 'build\release'))
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$stage = Join-Path $Output ('verify-'+[guid]::NewGuid().ToString('N'))
& (Join-Path $root 'Build.ps1') -Packaged -Output $stage
$Output = (Resolve-Path -LiteralPath $Output).Path
$compiler = Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$name = 'RdpLoginGuard-Setup-1.3.1-x64.exe'
$sources = @((Join-Path $root 'src\Firewall.cs'),(Join-Path $root 'src\Profile.cs'),(Join-Path $root 'src\FeedRules.cs'),(Join-Path $root 'src\TrustedLan.cs'), (Join-Path $PSScriptRoot 'Setup.cs'),
             (Join-Path $PSScriptRoot 'WindowsHost.cs'))
$flags = @('/nologo','/platform:x64','/optimize+','/r:Microsoft.CSharp.dll',
           '/r:System.Drawing.dll','/r:System.Windows.Forms.dll')
Push-Location -LiteralPath $stage
try {
    $manifest = Join-Path $PSScriptRoot 'Setup.manifest'
    & $compiler @flags /target:winexe "/out:$name" "/win32manifest:$manifest" '/resource:RdpLoginGuard.exe,RdpLoginGuard.exe' '/resource:RdpGuardPanel.exe,RdpGuardPanel.exe' @sources
    if ($LASTEXITCODE -ne 0) { throw 'Installer compilation failed' }
    & $compiler @flags /target:exe /out:SetupTests.exe /main:SetupTests @sources (Join-Path $root 'tests\SetupTests.cs')
    if ($LASTEXITCODE -ne 0) { throw 'Setup tests compilation failed' }
    & .\SetupTests.exe (Resolve-Path $name).Path
    if ($LASTEXITCODE -ne 0) { throw 'Installer test failed' }
    foreach ($network in '10.77.42.0/24','172.31.255.0/24','192.168.0.0/24') {
        Set-Content -LiteralPath .\trusted-lan.txt -Encoding ASCII -Value $network
        & .\RdpLoginGuard.exe --self-test
        if ($LASTEXITCODE -ne 0) { throw 'Installed worker policy test failed' }
    }
    $hash = (Get-FileHash -LiteralPath $name -Algorithm SHA256).Hash.ToLowerInvariant()
    Copy-Item -LiteralPath $name -Destination $Output -Force
    Set-Content -LiteralPath (Join-Path $Output 'SHA256SUMS.txt') -Value "$hash  $name" -Encoding ASCII
    Write-Output "PASS: $hash  $name"
} finally { Pop-Location }
