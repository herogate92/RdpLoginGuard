$ErrorActionPreference='Stop'
Push-Location (Split-Path $PSScriptRoot -Parent)
try {
.\Build.ps1 -Lan '10.77.42.0/24' -Output .\build\demo13
$fx=Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319'
Push-Location .\build\demo13
try {
& "$fx\csc.exe" /nologo /optimize+ /platform:x64 /define:PREVIEW /r:Microsoft.CSharp.dll /r:System.Xaml.dll "/r:$fx\WPF\WindowsBase.dll" "/r:$fx\WPF\PresentationCore.dll" "/r:$fx\WPF\PresentationFramework.dll" '/resource:Panel.xaml,Panel.xaml' /target:exe /out:Preview.exe Panel.cs ..\..\src\TrustedLan.cs ..\..\src\FeedRules.cs ..\..\src\FeedPanel.cs ..\..\src\Dialogs.cs ..\..\src\Profile.cs ..\..\src\Input.cs
if($LASTEXITCODE){throw 'Failed to build preview'}
.\Preview.exe sample
if($LASTEXITCODE){throw 'Failed to render'}
} finally {Pop-Location}
} finally {Pop-Location}
