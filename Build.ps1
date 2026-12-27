#Requires -Version 5.1
[CmdletBinding()]
param(
  [Parameter(Mandatory=$true,ParameterSetName="Fixed")][string]$Lan,
  [Parameter(Mandatory=$true,ParameterSetName="Setup")][switch]$Packaged,
  [Parameter(ParameterSetName="Fixed")][string]$ManualRule = 'RdpLoginGuard - manual addresses',
  [string]$Output = (Join-Path $PSScriptRoot 'build'),
  [Parameter(ParameterSetName="Fixed")][switch]$Tests
)
# Local build only, without installation or system changes.
$ErrorActionPreference='Stop'
if ($PSCmdlet.ParameterSetName -eq "Fixed") {
if ($Lan -notmatch '^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.0/24$'){throw 'Specify a private IPv4 /24'}
$a=[int]$Matches[1]
$b=[int]$Matches[2]
$c=[int]$Matches[3]
if ($b -gt 255 -or $c -gt 255 -or "$a.$b.$c.0/24" -cne $Lan -or
    !(($a -eq 10) -or ($a -eq 172 -and $b -ge 16 -and $b -le 31) -or ($a -eq 192 -and $b -eq 168))) {
    throw 'Specify a private IPv4 /24'
}
if ($ManualRule -notmatch '\A[a-zA-Z0-9가-힣 .()_-]{1,150}\z') {throw 'Unexpected display name'}
$prefix="$a.$b.$c"
} else { $Lan = ""; $prefix = "" }
$fx=Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319'
$csc=Join-Path $fx 'csc.exe'
if (!(Test-Path -LiteralPath $csc)){throw 'Requires 64-bit Windows with .NET Framework 4.8'}
if (!(Test-Path -LiteralPath $Output)) { $null=New-Item -ItemType Directory -Path $Output }
$Output=(Resolve-Path -LiteralPath $Output).Path
if((Get-Item -LiteralPath $Output).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Use a local build folder'}
function Expand-GuardSource([string]$file) {
    $s=[IO.File]::ReadAllText((Join-Path $PSScriptRoot $file))
    $s=$s.Replace('@@LAN@@',$prefix).Replace('@@NETWORK@@',$Lan).Replace('@@MANUAL@@',$ManualRule)
    if ($s -match '@@[A-Z]+@@'){throw "Unresolved placeholder in $file"}
    return $s
}
function Save-Source([string]$file,[string]$contents) {
    [IO.File]::WriteAllText((Join-Path $Output $file),$contents,[Text.UTF8Encoding]::new($true))
}
function Invoke-GuardCompiler([string[]]$CompilerOptions) {
    $shared = @((Join-Path $PSScriptRoot 'src\Firewall.cs'),(Join-Path $PSScriptRoot 'src\TrustedLan.cs'),(Join-Path $PSScriptRoot 'src\FeedRules.cs'),(Join-Path $PSScriptRoot 'src\Profile.cs'),(Join-Path $PSScriptRoot 'src\Input.cs'))
    if ($CompilerOptions -contains 'Panel.cs') { $shared += (Join-Path $PSScriptRoot 'src\TrafficPanel.cs'); $shared += (Join-Path $PSScriptRoot 'src\FeedPanel.cs'); $shared += (Join-Path $PSScriptRoot 'src\Dialogs.cs') }
    else {
        $shared += (Join-Path $PSScriptRoot 'src\ThreatFeed.cs')
        if ($CompilerOptions -notcontains '/out:FeedTests.exe') {
            $shared += (Join-Path $PSScriptRoot 'src\Resilience.cs')
            $shared += (Join-Path $PSScriptRoot 'src\CpuPacer.cs')
            $shared += (Join-Path $PSScriptRoot 'src\Watchdog.cs')
        }
    }
    & $csc /nologo /optimize+ /platform:x64 /r:System.Runtime.Serialization.dll @CompilerOptions @shared
    if($LASTEXITCODE -ne 0){throw 'C# compilation failed'}
}
Push-Location -LiteralPath $Output
try {
    $guard=Expand-GuardSource 'src\Guard.cs.in'
    Save-Source 'GuardV2.cs' $guard
    Save-Source 'Panel.cs' (Expand-GuardSource 'src\Panel.cs.in')
    Save-Source 'Panel.xaml' (Expand-GuardSource 'src\Panel.xaml.in')
    Invoke-GuardCompiler @('/target:exe','/out:RdpLoginGuard.exe','GuardV2.cs')
    Copy-Item -LiteralPath '.\RdpLoginGuard.exe' -Destination '.\RdpGuardExpiry.exe' -Force
    $refs=@('/r:System.Xaml.dll',"/r:$fx\WPF\WindowsBase.dll","/r:$fx\WPF\PresentationCore.dll","/r:$fx\WPF\PresentationFramework.dll",'/resource:Panel.xaml,Panel.xaml')
    Invoke-GuardCompiler ($refs+@('/target:winexe','/out:RdpGuardPanel.exe','Panel.cs'))
    if($Tests) {
        Invoke-GuardCompiler @('/define:LIST_TEST','/target:exe','/out:FeedTests.exe',(Join-Path $PSScriptRoot 'tests\FeedTests.cs'))
        # Replace firewall I/O and the production entry point in an isolated non-admin test build.
        $left=$guard.IndexOf('    static void Apply(string[] addresses)')
        $right=$guard.IndexOf('    // The event subscription')
        $main=$guard.IndexOf('    static int Main(string[] args)')
        if ($left -lt 1 -or $right -le $left -or $main -le $right) {throw 'Test seam missing'}
        $test=$guard.Substring(0,$left)+'    static string[] observed; static void Apply(string[] addresses){observed=addresses;}'+$guard.Substring($right,$main-$right)
        Save-Source 'Recovery.cs' ($test+(Expand-GuardSource 'tests\Recovery.cs.in'))
        Invoke-GuardCompiler @('/target:exe','/out:RecoveryTests.exe','Recovery.cs')
        $load=$guard.Substring(0,$main)
        $load=$load.Replace('item=Firewall.NewRule();','item=new MockRule();')
        $load=$load.Replace('policy=Firewall.Open();','applications++;').Replace('rules=policy.Rules;','rules=MockRules.Instance;')
        $load=$load.Replace('try { Rule(rules,protocol,addresses);','try { if(failNextTcp && protocol==6){failNextTcp=false;throw new IOException();} Rule(rules,protocol,addresses);')
        if($load -match 'Firewall\.Open\(|Firewall\.NewRule\(' -or !$load.Contains('MockRules.Instance')){throw 'Unisolated load test'}
        Save-Source 'LoadTests.cs' ($load+(Expand-GuardSource 'tests\LoadTests.cs.in'))
        Invoke-GuardCompiler @('/define:LIST_TEST','/main:Guard','/target:exe','/out:LoadTests.exe','LoadTests.cs',(Join-Path $PSScriptRoot 'tests\FeedTests.cs'),(Join-Path $PSScriptRoot 'tests\CpuLoadTests.cs'))
    }
    Write-Output "Built in $Output"
}finally{Pop-Location}
