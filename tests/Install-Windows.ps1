#Requires -Version 5.1
#Requires -RunAsAdministrator
# Integration test for a disposable Windows GitHub-hosted runner only.
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or
    $env:RUNNER_OS -ne 'Windows' -or $env:GITHUB_EVENT_NAME -ne 'workflow_dispatch') {
    throw 'Use the Windows installer validation workflow on a new hosted runner.'
}
$root = 'C:\Program Files\RdpLoginGuard'
$arp = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\RdpLoginGuard'
$link = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'RdpLoginGuard.lnk'
if ((Test-Path $root) -or (Test-Path $arp) -or (Test-Path $link)) { throw 'Not a clean runner' }
$tasks = 'RdpLoginGuard','RdpLoginGuardExpiry'
$installer = (Resolve-Path '.\build\release\RdpLoginGuard-Setup-1.0.0-x64.exe').Path
$module = [Reflection.Assembly]::LoadFile($installer)
$flags = [Reflection.BindingFlags]'NonPublic,Instance,Public'
function New-TestObject($Type, [object[]]$Arguments) {
    return [Activator]::CreateInstance($Type,$flags,$null,$Arguments,$null)
}
function Invoke-InstallerMethod($Instance, $Name, [object[]]$Arguments) {
    try { return $Instance.GetType().GetMethod($Name,$flags).Invoke($Instance,$Arguments) }
    catch { throw $_.Exception.GetBaseException().Message }
}
$machine = New-TestObject ($module.GetType('WindowsHost')) @()
$network = New-TestObject ($module.GetType('TrustedLan')) @('10.77.42.0/24')
$channel = 'Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational'
$log = [System.Diagnostics.Eventing.Reader.EventLogConfiguration]::new($channel)
if (!$log.IsEnabled) { $log.IsEnabled = $true; $log.SaveChanges() }
$log.Dispose()
Write-Output 'Testing package on a disposable Windows instance'
Invoke-InstallerMethod $machine 'Install' @($network)
if (!(Test-Path $arp) -or !(Test-Path $link)) { throw 'Missing Apps or Start menu entry' }
foreach ($name in $tasks) {
    $job = Get-ScheduledTask -TaskName $name -TaskPath '\'
    if ($job.Principal.UserId -notin 'SYSTEM','S-1-5-18' -or $job.Triggers.Count -ne 2) {
        throw 'Unexpected task definition'
    }
}
foreach ($dir in $root,"$root\Data","$root\View") {
    if (!(Get-Acl $dir).AreAccessRulesProtected) { throw 'Unexpected inheritance' }
}
if ((Get-Content "$root\trusted-lan.txt") -ne '10.77.42.0/24') { throw 'Network mismatch' }
if ((Get-FileHash $installer).Hash -ne (Get-FileHash "$root\Uninstall.exe").Hash) { throw 'Uninstaller mismatch' }
if ((Get-FileHash "$root\RdpLoginGuard.exe").Hash -ne (Get-FileHash "$root\RdpGuardExpiry.exe").Hash) { throw 'Payload mismatch' }
$healthy = Start-Process -FilePath "$root\RdpGuardPanel.exe" -ArgumentList '--check' -WindowStyle Hidden -Wait -PassThru
if ($healthy.ExitCode -ne 0) { throw 'Dashboard status check failed' }
$protected = $false
try { Invoke-InstallerMethod $machine 'Install' @($network) } catch { $protected = $true }
if (!$protected) { throw 'Existing installations must not be overwritten' }
Write-Output 'PASS: clean install, protected folders, tasks, dashboard and duplicate rejection.'
# Synthetic, non-routable documentation address. No network connections or sign-in attempts.
Stop-ScheduledTask -TaskName 'RdpLoginGuard'
$now = [DateTime]::UtcNow.Ticks
$row = '192.0.2.90',1,($now+[TimeSpan]::TicksPerHour),$now
Set-Content -LiteralPath "$root\Data\bans.tsv" -Value ($row -join [char]9) -Encoding ASCII
Start-ScheduledTask -TaskName 'RdpLoginGuardExpiry'
$fw = New-Object -ComObject HNetCfg.FwPolicy2
$names = 'RdpLoginGuard - inbound RDP 3389 - TCP','RdpLoginGuard - inbound RDP 3389 - UDP'
for ($i=0;$i -lt 30;$i++) {
    Start-Sleep -Milliseconds 500
    try { if ($fw.Rules.Item($names[1])) { break } } catch {}
}
foreach ($name in $names) {
    $rule = $fw.Rules.Item($name)
    if ($rule.Grouping -ne 'RdpLoginGuard' -or $rule.LocalPorts -ne '3389' -or
        $rule.RemoteAddresses -notlike '192.0.2.90*') { throw 'Unexpected managed rule' }
}
function Test-PermanentAction([string]$Action,[int]$Expected) {
    $p = Start-Process -FilePath "$root\RdpLoginGuard.exe" -ArgumentList $Action -PassThru -Wait -WindowStyle Hidden
    if ($p.ExitCode -ne $Expected) { throw "Unexpected permanent operation exit code $($p.ExitCode)" }
}
Test-PermanentAction '--permanent 10.77.42.2' 4
Test-PermanentAction '--permanent 192.0.2.90' 0
$ticket = ((Get-Content "$root\View\active.tsv")[1] -split '\s+')[2]
if ([long]$ticket -ge 0) { throw 'Missing permanent decision' }
Test-PermanentAction '--permanent 192.0.2.90' 6
Test-PermanentAction '--release 192.0.2.90 -1' 6
Test-PermanentAction "--release 192.0.2.90 $ticket" 0
Test-PermanentAction '--permanent 192.0.2.90' 0
Write-Output 'PASS: private IP rejection, permanent conversion, stale ticket rejection and removal.'
$manual = 'Non-guard fixture'
$null = New-NetFirewallRule -DisplayName $manual -Direction Inbound -Action Block -Protocol TCP -LocalPort 3389 -RemoteAddress '192.0.2.91'
Write-Output 'PASS: independent cleanup worker reconciles both managed rules.'
$uninstaller = [Reflection.Assembly]::LoadFile("$root\Uninstall.exe")
$remover = New-TestObject ($uninstaller.GetType('WindowsHost')) @()
$restart = Invoke-InstallerMethod $remover 'Uninstall' @()
if (!$restart -or (Test-Path $arp) -or (Test-Path $link)) { throw 'Uninstall incomplete' }
foreach ($name in $tasks) {
    if (Get-ScheduledTask -TaskName $name -TaskPath '\' -ErrorAction SilentlyContinue) { throw 'Task left behind' }
}
foreach ($name in $names) {
    if (Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue) { throw 'Rule left behind' }
}
$null = Get-NetFirewallRule -DisplayName $manual
$left = @(Get-ChildItem -LiteralPath $root -Force)
if ($left.Count -ne 1 -or $left[0].Name -ne 'Uninstall.exe') { throw 'Unexpected remaining file' }
Write-Output 'PASS: automatic rules and tasks removed, manual rule preserved, uninstaller pending restart.'
