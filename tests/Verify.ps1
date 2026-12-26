#Requires -Version 5.1
[CmdletBinding()]
param([string]$Output = (Join-Path (Split-Path $PSScriptRoot -Parent) 'build'))
$ErrorActionPreference='Stop'
$root=Split-Path $PSScriptRoot -Parent
$new=Join-Path $Output ('check-'+[Guid]::NewGuid().ToString('N'))
& (Join-Path $root 'Build.ps1') -Lan '10.77.42.0/24' -Output $new -Tests
& (Join-Path $new 'RdpLoginGuard.exe') --self-test
if($LASTEXITCODE -ne 0){throw 'Policy test failed'}
& (Join-Path $new 'RecoveryTests.exe')
if($LASTEXITCODE -ne 0){throw 'Recovery test failed'}
& (Join-Path $new 'FeedTests.exe')
if ($LASTEXITCODE -ne 0){throw 'Feed tests failed'}
foreach ($invalid in '0.0.0.0/0','10.77.42.0/16','10.77.999.0/24','192.0.2.0/24','10.77.42.2/24'){
    $rejected=$false
    try { & (Join-Path $root 'Build.ps1') -Lan $invalid -Output $new }
    catch { if ($_.Exception.Message -match 'private IPv4 /24'){$rejected=$true}else{throw} }
    if(!$rejected){throw 'Invalid LAN was accepted'}
}
Write-Output 'PASS: only canonical private IPv4 /24 networks are accepted.'
