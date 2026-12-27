$ErrorActionPreference='Stop'
Push-Location (Split-Path $PSScriptRoot -Parent)
try {
.\Build.ps1 -Lan '10.77.42.0/24' -Output .\build\demo14
$fx=Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319'
Push-Location .\build\demo14
try {
& "$fx\csc.exe" /nologo /optimize+ /platform:x64 /define:PREVIEW /r:System.Xaml.dll "/r:$fx\WPF\WindowsBase.dll" "/r:$fx\WPF\PresentationCore.dll" "/r:$fx\WPF\PresentationFramework.dll" '/resource:Panel.xaml,Panel.xaml' /target:exe /out:Preview.exe Panel.cs ..\..\src\Firewall.cs ..\..\src\TrustedLan.cs ..\..\src\FeedRules.cs ..\..\src\FeedPanel.cs ..\..\src\TrafficPanel.cs ..\..\src\Dialogs.cs ..\..\src\Profile.cs ..\..\src\Input.cs
if($LASTEXITCODE){throw 'Failed to build preview'}
.\Preview.exe sample
if($LASTEXITCODE){throw 'Failed to render'}
} finally {Pop-Location}
} finally {Pop-Location}
