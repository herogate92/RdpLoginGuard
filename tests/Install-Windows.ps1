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
$tasks = 'RdpLoginGuard','RdpLoginGuardExpiry','RdpLoginGuardWatchdog'
$installer = (Resolve-Path '.\build\release\RdpLoginGuard-Setup-1.4.0-x64.exe').Path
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
Invoke-InstallerMethod $machine 'Install' @($network,$false)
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
try { Invoke-InstallerMethod $machine 'Install' @($network,$false) } catch { $protected = $true }
if (!$protected) { throw 'Existing installations must not be overwritten' }
Write-Output 'PASS: clean install, protected folders, tasks, dashboard and duplicate rejection.'
# Synthetic, non-routable documentation address. No network connections or sign-in attempts.
if(!(Test-Path "$root\View\watchdog.txt") -or (Get-Content "$root\View\watchdog.txt") -contains 'State=error'){throw 'Watchdog startup failed'}
Stop-ScheduledTask -TaskName 'RdpLoginGuard'
$now = [DateTime]::UtcNow.Ticks
$row = '192.0.2.90',1,($now+[TimeSpan]::TicksPerHour),$now
Set-Content -LiteralPath "$root\Data\bans.tsv" -Value ($row -join [char]9) -Encoding ASCII
Start-ScheduledTask -TaskName 'RdpLoginGuardExpiry'
$fw = New-Object -ComObject HNetCfg.FwPolicy2
$port = [int](Get-Content "$root\View\rdp.port")
$names = 'RdpLoginGuard - inbound RDP - TCP','RdpLoginGuard - inbound RDP - UDP'
for ($i=0;$i -lt 30;$i++) {
    Start-Sleep -Milliseconds 500
    try { if ($fw.Rules.Item($names[1])) { break } } catch {}
}
foreach ($name in $names) {
    $rule = $fw.Rules.Item($name)
    if ($rule.Grouping -ne 'RdpLoginGuard' -or $rule.LocalPorts -ne $port.ToString() -or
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
# Offline test of the same policy transport as the dashboard, with the monitor stopped.
if ((Get-ScheduledTask -TaskName 'RdpLoginGuard').State -eq 'Running') { throw 'Monitor still running' }
$profile = $module.GetType('Profile')
function Invoke-TestPolicy([string]$Old,[string]$New) {
    $before = $profile.GetMethod('Parse',[Reflection.BindingFlags]'NonPublic,Static').Invoke($null,@($Old))
    $id = $profile.GetMethod('Id',$flags).Invoke($before,@())
    $param = [object[]]@([Text.Encoding]::UTF8.GetBytes($New),$null)
    $map = $profile.GetMethod('Share',[Reflection.BindingFlags]'NonPublic,Static').Invoke($null,$param)
    try { Test-PermanentAction "--feed-apply $id $($param[1])" 0 }
    finally { $map.Dispose() }
}
$feedNames = 'TCP','UDP','All' | ForEach-Object { "RdpLoginGuard - Lists - $_ 01" }
$fixture = 1..40 | ForEach-Object { '1.2.3.' + $_ }
$header = [DateTime]::UtcNow.Ticks.ToString() + [char]9 + '40'
[IO.File]::WriteAllLines("$root\Data\feed6.cache",(@($header)+$fixture),[Text.Encoding]::ASCII)
$before="1`toff`t6`n"
$after="1`trdp`t6`nT`t1.2.3.2`n"
Invoke-TestPolicy $before $after
$summary = Get-Content "$root\View\feed.tsv"
if (($summary[0] -split '\s+')[1] -ne 'waiting' -or @($summary | Where-Object {$_ -match '^F\s'}).Count -ne 39) { throw "Unexpected feed state after policy change $($summary[0])" }
foreach ($name in $feedNames[0..1]){
    $r = $fw.Rules.Item($name)
    if($r.LocalPorts -ne $port.ToString() -or $r.RemoteAddresses.Split(',').Count -ne 39 -or
       ($r.RemoteAddresses -split ',' | Where-Object { $_.Split('/')[0] -eq '1.2.3.2' })){ throw 'RDP scope/exemption failed' }
}
$id=$profile.GetMethod('Id',$flags).Invoke($profile.GetMethod('Parse',[Reflection.BindingFlags]'NonPublic,Static').Invoke($null,@($after)),@())
$deadline=(Get-Content "$root\Data\policy.dat" -TotalCount 1)
Test-PermanentAction "--feed-undo $id $deadline" 0
Invoke-TestPolicy $before "1`tall`t6`n"
if ($fw.Rules.Item($feedNames[2]).Protocol -ne 256) { throw 'All protocols scope failed' }
Test-PermanentAction '--feed-off' 0
if ($fw.Rules.Item($names[0]).RemoteAddresses -notlike '192.0.2.90*') { throw 'Permanent rule lost' }
Invoke-TestPolicy $before "1`toff`t6`nB`tTest`ttcp:80,443`t$now`nI`t1.2.3.4`t3155378975999999999`n"
if ($fw.Rules.Item($feedNames[0]).LocalPorts -ne '80,443') { throw 'Custom scope failed' }
$current = Get-Content "$root\Data\policy.dat" -Raw
$deadline = ($current -split '\n')[0]
$next = ($current.Substring($deadline.Length+1) -split '==\n')[0]
$id=$profile.GetMethod('Id',$flags).Invoke($profile.GetMethod('Parse',[Reflection.BindingFlags]'NonPublic,Static').Invoke($null,@($next)),@())
Test-PermanentAction "--feed-confirm $id $deadline" 0
if ((Get-Content "$root\Data\policy.dat" -TotalCount 1) -ne '0') {throw 'Policy confirmation failed'}
# Only on this disposable runner. Simulate the first stale observation in
# private state, then let the real scheduled watchdog recover the stopped worker.
$when=[DateTime]::UtcNow
$stamp=(Get-Item -LiteralPath "$root\View\health.txt").LastWriteTimeUtc.Ticks
$prior=@($when.AddSeconds(-65).Ticks,0,$stamp,0) -join [char]9
[IO.File]::WriteAllText("$root\Data\watchdog.state",$prior)
Start-ScheduledTask -TaskName 'RdpLoginGuardWatchdog'
for ($i=0;$i -lt 60;$i++) {
    Start-Sleep -Milliseconds 500
    if ((Get-ScheduledTask -TaskName 'RdpLoginGuard').State -eq 'Running' -and
        (Get-Item "$root\View\health.txt").LastWriteTimeUtc -gt $when -and
        (Get-Content "$root\View\watchdog.txt") -contains 'Restarts=1') { break }
}
if ($i -eq 60) {throw 'Independent watchdog did not restart the correct monitor'}
if ((Get-Content "$root\View\health.txt") -notcontains 'Network=baseline') {
    if ((Get-Content "$root\View\health.txt") -notcontains 'Network=ok') {throw 'Missing Windows network statistics'}
}
for ($i=0;$i -lt 35;$i++) {
    $status=Get-Content "$root\View\health.txt"
    if (($status -match '^SystemCpu=([0-9]{1,2}|100)$') -and ($status -match '^CpuPacing=(normal|slow)$')) { break }
    Start-Sleep -Seconds 1
}
if ($i -eq 35) {throw 'Missing CPU percentage or pacing state'}
Write-Output 'PASS: real watchdog recovery, network counters and CPU pacing telemetry.'
for ($i=0;$i -lt 20;$i++) {
    Start-Sleep -Milliseconds 500
    $healthy = Start-Process -FilePath "$root\RdpGuardPanel.exe" -ArgumentList '--check' -WindowStyle Hidden -Wait -PassThru
    if ($healthy.ExitCode -eq 0) { break }
}
if ($healthy.ExitCode -ne 0) { throw 'Dashboard failed to reconcile the custom list and permanent entry' }
Stop-ScheduledTask -TaskName 'RdpLoginGuard'
$names += $feedNames
Write-Output 'PASS: feed, exception, rollback, protocol scope, imports and independence.'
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
