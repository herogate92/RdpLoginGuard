#Requires -Version 5.1
[CmdletBinding()]
param([ValidateRange(10,1500)][int]$Rounds=500)
$ErrorActionPreference='Stop'
$root=Split-Path $PSScriptRoot -Parent
$target=Join-Path $root ('build\load-'+[Guid]::NewGuid().ToString('N'))
& (Join-Path $root 'Build.ps1') -Lan '10.77.42.0/24' -Tests -Output $target
& (Join-Path $target 'LoadTests.exe') $Rounds
if($LASTEXITCODE){throw 'Offline load or recovery test failed'}
# Separate processes keep the two measurements independent, including their peaks.
foreach($mode in 'fixed','auto'){
    $trial=Join-Path $target ('load-'+$mode)
    $null=New-Item -ItemType Directory -Path $trial
    Copy-Item -LiteralPath (Join-Path $target 'LoadTests.exe') -Destination $trial
    & (Join-Path $trial 'LoadTests.exe') $mode
    if($LASTEXITCODE){throw "CPU pacing test failed ($mode)"}
}
