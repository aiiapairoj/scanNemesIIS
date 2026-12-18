#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
 [string]$OutputDir=(Join-Path $PSScriptRoot 'Evidence'),
 [string[]]$ExtraFileRoots=@(),
 [switch]$IncludeSysmon,
 [ValidateRange(1,365)][int]$LookbackDays=30
)
$ErrorActionPreference='Stop'
# Local, read-only evidence collection. No remote changes, exploit, credentials, machineKey contents or log contents exported.
$issues=New-Object 'System.Collections.Generic.List[string]'
$hits=New-Object 'System.Collections.Generic.List[object]'
$coverage=New-Object 'System.Collections.Generic.List[string]'
function Issue([string]$s) { $issues.Add($s) }
function Hit([string]$kind,[string]$value,[string]$location) {
 $hits.Add([pscustomobject]@{ Type=$kind; Indicator=$value; Evidence=$location })
}
$rules=Get-Content -Raw (Join-Path $PSScriptRoot 'IOCs.json') | ConvertFrom-Json
$matrix=Import-Csv (Join-Path $PSScriptRoot 'PatchMatrix.csv')
$now=Get-Date
$os=Get-CimInstance Win32_OperatingSystem
$localIPs=@(Get-NetIPAddress -AddressFamily IPv4 | Where-Object {$_.IPAddress -match '^192\.168\.3\.([1-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-4])$'} | Select-Object -ExpandProperty IPAddress -Unique)
if ($localIPs.Count -eq 0) { throw 'No in-scope IPv4 address on this host.' }
$release=$null; $net4='Unknown'; $net35='Unknown'
try {
 $r=if(Test-Path 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full'){Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction Stop}else{$null}
 if ($r -and $r.Release) {
  $release=[int]$r.Release
  if ($release -ge 533320) { $net4='4.8.1' }
  elseif ($release -ge 528040) { $net4='4.8' }
  elseif ($release -ge 461808) { $net4='4.7.2' }
  elseif ($release -ge 394802) { $net4='4.6.2-4.7.2' }
  else { $net4='Older 4.x' }
 } elseif ($r -and $r.Install -eq 1) { $net4='Older 4.x' }
 else { $net4='Not detected' }
 $n=if(Test-Path 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5'){Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5' -ErrorAction Stop}else{$null}
 $net35=if ($n -and $n.Install -eq 1) {'Installed'} else {'Not detected'}
} catch { Issue 'Framework registry inventory incomplete' }

$iis='Unknown'; $version=''; $asp='Unknown'; $pools=@(); $bindings=@(); $featureEvidence=@()
try {
 $key=if(Test-Path 'HKLM:\SOFTWARE\Microsoft\InetStp'){Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\InetStp' -ErrorAction Stop}else{$null}
 $svc=Get-Service W3SVC -ErrorAction SilentlyContinue
 if ($key -or $svc) {
  $iis='Installed'; $version=if($key){ [string]$key.VersionString } else {'Unknown'}
  $featureEvidence=@(Get-WindowsOptionalFeature -Online | Where-Object {$_.FeatureName -in @('IIS-ASPNET','IIS-ASPNET45','IIS-NetFxExtensibility','IIS-NetFxExtensibility45')} | ForEach-Object {"$($_.FeatureName):$($_.State)"})
  if ($featureEvidence | Where-Object {$_ -match '^IIS-ASPNET(45)?:Enabled$'}) { $asp='Classic ASP.NET enabled' }
  elseif ($featureEvidence.Count -gt 0) { $asp='Not confirmed; verify all applications' }
  Import-Module WebAdministration -ErrorAction Stop
  $pools=@(Get-ChildItem IIS:\AppPools | ForEach-Object {"$($_.Name):$($_.managedRuntimeVersion)"})
  $bindings=@(Get-WebBinding | ForEach-Object {"$($_.protocol) $($_.bindingInformation)"})
  if ($pools | Where-Object {$_ -match ':v[24]\.0$'}) { $asp='Classic ASP.NET candidate' }
 } else { $iis='Not detected'; $asp='Not applicable (IIS not detected)' }
} catch { Issue 'IIS feature, app pool or binding inventory incomplete; review manually' }
$installed=@(); $qfeOK=$false; $cbsOK=$false
try {
 $installed+=@(Get-HotFix | ForEach-Object {
  [pscustomobject]@{KB=([string]$_.HotFixID).ToUpperInvariant(); InstalledOn=if($_.InstalledOn){try{([datetime]$_.InstalledOn).ToString('o')}catch{''}}else{''}; Source='QFE'}
 })
 $qfeOK=$true
} catch { Issue 'QFE inventory unavailable' }
try {
 $installed+=@(Get-WindowsPackage -Online | Where-Object {$_.PackageState -eq 'Installed' -and $_.PackageName -match 'KB\d{6,8}'} | ForEach-Object {
  $kb=([regex]::Match($_.PackageName,'KB\d{6,8}','IgnoreCase')).Value.ToUpperInvariant()
  [pscustomobject]@{KB=$kb; InstalledOn=if($_.InstallTime){try{([datetime]$_.InstallTime).ToString('o')}catch{''}}else{''}; Source='CBS'}
 })
 $cbsOK=$true
} catch { Issue 'CBS installed package inventory unavailable' }
# Exact KB match only. No use of Windows update offering IDs or update history as proof.
$expected=@(); $patch='Unknown'; $reboot='Unknown'
$boot=[datetime]$os.LastBootUpTime
if ($iis -eq 'Not detected') { $patch='Not applicable'; $reboot='Not applicable' }
elseif ($iis -eq 'Installed' -and $os.ProductType -in 2,3) {
 $expected=@($matrix | Where-Object {$_.OSBuild -eq $os.BuildNumber -and $_.Framework4 -eq $net4} | Select-Object -ExpandProperty KB)
 if ($net35 -eq 'Installed' -and ($os.BuildNumber -eq '14393' -or $net4 -eq 'Not detected')) {
  $expected+=@($matrix | Where-Object {$_.OSBuild -eq $os.BuildNumber -and $_.Framework4 -eq '3.5'} | Select-Object -ExpandProperty KB)
 }
 $expected=@($expected | Sort-Object -Unique)
 if ($expected.Count -eq 0 -or $net4 -eq 'Unknown' -or $net35 -eq 'Unknown' -or $net4 -eq 'Older 4.x') { $patch='Unknown - unmapped or incomplete' }
 else {
  $missing=@($expected | Where-Object {$_ -notin @($installed.KB)})
  if ($missing.Count) { $patch='Not verified - exact KB absent; check supersedence' }
  else {
   $patch='Exact KB verified'
   $dated=@()
   foreach($kb in $expected) {
    $dates=@($installed | Where-Object {$_.KB -eq $kb -and $_.InstalledOn} | ForEach-Object {try{[datetime]$_.InstalledOn}catch{}} | Sort-Object -Descending)
    if ($dates.Count) {$dated+=$dates[0]}
   }
   # QFE dates can be day-only; require boot on a later day to avoid false confirmation.
   if ($dated.Count -eq $expected.Count) {
    $last=($dated | Sort-Object -Descending | Select-Object -First 1)
    $reboot=if ($boot.Date -gt $last.Date) {'Verified - boot later date'} elseif ($boot.Date -lt $last.Date) {'Required - boot before update'} else {'Unknown - same-day timestamp'}
   }
  }
 }
} else { $patch='Unknown - OS or IIS state outside matrix' }
$pending=if((Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')){'Yes'}else{'Not detected'}
if ($pending -eq 'Yes' -and $iis -eq 'Installed') {$reboot='Pending reboot'}

# Read-only IOC checks. Never connect to threat infrastructure.
try {
 $dns=@(Get-DnsClientCache)
 foreach($d in $dns) {
  foreach($name in @($d.Entry,$d.Name,$d.RecordName,$d.Data)) {
   if ([string]$name -and ([string]$name).TrimEnd('.') -in $rules.domains) { Hit 'Domain' ([string]$name) 'DNS cache (volatile)' }
  }
 }
 $coverage.Add('DNS cache snapshot')
} catch {Issue 'DNS cache unavailable'}
try {
 foreach($conn in @(Get-NetTCPConnection)) {
  if ($conn.RemoteAddress -in $rules.ips) {Hit 'IP' $conn.RemoteAddress "TCP snapshot PID $($conn.OwningProcess)"}
 }
 $coverage.Add('TCP connection snapshot')
} catch {Issue 'TCP snapshot unavailable'}
$procs=@()
try {
 $procs=@(Get-CimInstance Win32_Process)
 $workers=@($procs | Where-Object {$_.Name -in 'w3wp.exe','iisexpress.exe'} | Select-Object -ExpandProperty ProcessId)
 foreach($p in $procs) {
  if ($p.ParentProcessId -in $workers -and $p.Name -in 'cmd.exe','powershell.exe','pwsh.exe','certutil.exe','whoami.exe','net.exe') {
   Hit 'Behavior' $p.Name "Current IIS child PID $($p.ProcessId); investigate"
  }
 }
 $coverage.Add('Running processes (snapshot)')
} catch {Issue 'Process inventory unavailable'}
# Bounded file search: direct known-name checks in standard roots and running executable locations.
$roots=@($env:windir, (Join-Path $env:windir 'Temp'), (Join-Path $env:windir 'System32'), $env:ProgramData, $env:TEMP, (Join-Path $env:SystemDrive 'inetpub\wwwroot'))+$ExtraFileRoots
$files=@()
foreach($root in @($roots | Where-Object {$_} | Sort-Object -Unique)) {
 if ($root -notmatch '^[A-Za-z]:\\' -or $root -match '^\\\\') {Issue "Skipped non-local root: $root";continue}
 try {
  if(Test-Path -LiteralPath $root -PathType Container) {
   foreach($name in $rules.candidateNames) {
    $path=Join-Path $root $name
    if(Test-Path -LiteralPath $path -PathType Leaf){$files+=$path}
   }
  }
 }catch{Issue "File check failed: $root"}
}
$files+=@($procs | Where-Object {$_.Name -in $rules.candidateNames -and $_.ExecutablePath} | Select-Object -ExpandProperty ExecutablePath)
foreach($f in @($files | Sort-Object -Unique)) {
 try {
  if($f -notmatch '^[A-Za-z]:\\'){continue}
  $item=Get-Item -LiteralPath $f
  if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){Issue "Skipped reparse file: $f";continue}
  if($item.Length -gt 104857600){Issue "Skipped candidate >100MB: $f";continue}
  $hash=(Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash.ToLowerInvariant()
  if($hash -in $rules.sha256){Hit 'SHA256' $hash $f}
 }catch{Issue "Could not hash: $f"}
}
$coverage.Add('Known-name targeted SHA256 checks; not a disk scan')
if ($IncludeSysmon) {
 try {
  $since=$now.AddDays(-$LookbackDays)
  $events=@(Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational';Id=1;StartTime=$since} -MaxEvents 20000 -ErrorAction Stop)
  foreach($e in $events) {
   $x=[xml]$e.ToXml(); $d=@{}
   foreach($v in $x.Event.EventData.Data){$d[[string]$v.Name]=[string]$v.'#text'}
   if ($d.ParentImage -match '\\(w3wp|iisexpress)\.exe$' -and $d.Image -match '\\(cmd|powershell|pwsh|certutil|whoami|net)\.exe$') {Hit 'Behavior' ([IO.Path]::GetFileName($d.Image)) "Sysmon event $($e.RecordId) $($e.TimeCreated.ToString('o'))"}
   foreach($h in $rules.sha256){if($d.Hashes -match "(?i)SHA256=$h(?:,|$)"){Hit 'SHA256' $h "Sysmon event $($e.RecordId)"}}
  }
  $coverage.Add("Sysmon process creation up to 20000 newest events, $LookbackDays days")
  if($events.Count -ge 20000){Issue 'Sysmon event cap reached; review retention'}
 } catch {Issue 'Sysmon unavailable, no matching events, or access denied; history not verified'}
} else {Issue 'Historical Sysmon not requested; review EDR/SIEM and IIS/WAF logs separately'}
$hitList=@($hits | Sort-Object Type,Indicator,Evidence -Unique)
$ioc=if($hitList.Count -gt 0){'MATCH - investigate'}else{'No match in limited checks'}
$risk='UNKNOWN'
if($hitList | Where-Object {$_.Type -eq 'SHA256'}){$risk='CRITICAL'}
elseif($hitList.Count -gt 0){$risk='HIGH'}
elseif($iis -eq 'Installed' -and $asp -notlike 'Not applicable*' -and ($patch -ne 'Exact KB verified' -or $reboot -notlike 'Verified*')){$risk='HIGH'}
elseif($iis -eq 'Installed'){$risk='MEDIUM'}
elseif($iis -eq 'Not detected' -and $issues.Count -eq 0){$risk='LOW'}
# LOW means lower observed NemesIIS exposure, never a clean bill of health.
$record=[pscustomobject]@{
 SchemaVersion=1; CVE='CVE-2026-142748'; Computer=$env:COMPUTERNAME; IPs=$localIPs; CollectedAt=$now.ToString('o');
 OS=$os.Caption; OSBuild=[string]$os.BuildNumber; IIS=$iis; IISVersion=$version; ASPNET=$asp;
 AppPools=$pools; Bindings=$bindings; Net35=$net35; Net4=$net4; Release=$release;
 ExpectedKB=$expected; InstalledKB=@($installed | Where-Object {$_.KB -in $expected}); PatchStatus=$patch;
 QFEInventory=$qfeOK; CBSInventory=$cbsOK; LastBoot=$boot.ToString('o'); RebootStatus=$reboot; PendingReboot=$pending;
 IOCStatus=$ioc; IOCHits=$hitList; Coverage=$coverage.ToArray(); Limitations=$issues.ToArray(); RiskLevel=$risk
}
New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null
$path=Join-Path $OutputDir ("host-$env:COMPUTERNAME-"+$now.ToString('yyyyMMdd-HHmmss')+'.json')
$record | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $path -Encoding UTF8
Write-Host "Saved: $path"
