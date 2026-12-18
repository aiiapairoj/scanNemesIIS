#Requires -Version 5.1
[CmdletBinding()]
param(
 [string]$EvidenceDir=(Join-Path $PSScriptRoot 'Evidence'),
 [string]$NmapXml,
 [string]$OutputDir=(Join-Path $PSScriptRoot 'Reports'),
 [switch]$CsvOnly
)
$ErrorActionPreference='Stop'
New-Item -ItemType Directory -Path $OutputDir -Force|Out-Null
$scope=@(1..254|ForEach-Object {"192.168.3.$_"})
$net=@{}; $hostMap=@{}; $warnings=New-Object 'System.Collections.Generic.List[string]'
if(-not $NmapXml -and (Test-Path -LiteralPath $EvidenceDir)){
 $latest=Get-ChildItem -LiteralPath $EvidenceDir -Filter 'nmap-*.xml' -File|Sort-Object LastWriteTime -Descending|Select-Object -First 1
 if($latest){$NmapXml=$latest.FullName}
}
if($NmapXml){
 $settings=New-Object System.Xml.XmlReaderSettings
 $settings.DtdProcessing=[System.Xml.DtdProcessing]::Ignore; $settings.XmlResolver=$null
 $reader=[System.Xml.XmlReader]::Create((Resolve-Path -LiteralPath $NmapXml).Path,$settings)
 try{$xml=New-Object System.Xml.XmlDocument;$xml.XmlResolver=$null;$xml.Load($reader)}finally{$reader.Dispose()}
 if ($xml.DocumentElement.Name -ne 'nmaprun'){throw 'Invalid Nmap XML'}
 if($xml.nmaprun.runstats.finished.exit -ne 'success'){$warnings.Add('Nmap did not indicate success; coverage partial')}
 foreach($h in $xml.SelectNodes('/nmaprun/host')){
  $ip=($h.SelectSingleNode('address[@addrtype="ipv4"]')).addr
  if($ip -notin $scope){continue}
  $open=@($h.SelectNodes('ports/port[state/@state="open"]'))
  $portList=@($open|ForEach-Object {"$($_.portid)/$($_.protocol)"})
  $services=@($open|ForEach-Object {"$($_.portid): $($_.service.name) $($_.service.product) $($_.service.version)".Trim()})
  $iisHint=if(($services -join ' ') -match 'Microsoft[- ]IIS|Internet Information Services'){'IIS candidate'}else{'Not confirmed by network'}
  $status=if($open.Count){'Open port observed'}else{'No open selected port observed; reachability unknown'}
  if($h.status.state -ne 'up'){$status='Nmap host status: '+$h.status.state}
  $net[$ip]=[pscustomobject]@{Status=$status;Ports=($portList -join ', ');Services=($services -join ' | ');IISHint=$iisHint}
 }
}else{$warnings.Add('No Nmap XML supplied; network results not assessed')}
if(Test-Path -LiteralPath $EvidenceDir){
 foreach($f in Get-ChildItem -LiteralPath $EvidenceDir -Filter 'host-*.json' -File){
  try{
   $o=Get-Content -Raw -LiteralPath $f.FullName|ConvertFrom-Json
   if($o.SchemaVersion -ne 1 -or $o.CVE -ne 'CVE-2026-142748'){throw 'Unsupported schema'}
   $dt=[datetimeoffset]$o.CollectedAt
   foreach($ip in @($o.IPs)){
    if($ip -notin $scope){continue}
    if($hostMap.ContainsKey($ip) -and $hostMap[$ip].Computer -ne $o.Computer){$warnings.Add("IP $ip has multiple host identities; latest evidence used, verify DHCP/identity")}
    if(-not $hostMap.ContainsKey($ip) -or $dt -gt [datetimeoffset]$hostMap[$ip].CollectedAt){$hostMap[$ip]=$o}
   }
  }catch{$warnings.Add("Ignored unreadable or invalid evidence: $($f.Name)")}
 }
}
$assets=@(foreach($ip in $scope){
 $n=$net[$ip];$h=$hostMap[$ip]
 $risk='UNKNOWN'; $ioc='Not assessed'; $patch='Not assessed'; $reboot='Not assessed'
 $iis=if($n){$n.IISHint}else{'Not assessed'}
 $netStatus=if($n){$n.Status}elseif($NmapXml){'No host record; coverage unknown'}else{'Not run'}
 if($n -and $n.IISHint -eq 'IIS candidate'){$risk='HIGH'}
 if($h){
  $iis=$h.IIS;$risk=if($h.RiskLevel -in 'CRITICAL','HIGH','MEDIUM','LOW','UNKNOWN'){$h.RiskLevel}else{'UNKNOWN'}
  $ioc=$h.IOCStatus;$patch=$h.PatchStatus;$reboot=$h.RebootStatus
  if($n -and $n.IISHint -eq 'IIS candidate' -and $h.IIS -ne 'Installed' -and $risk -ne 'CRITICAL'){$risk='HIGH';$iis='Conflicting evidence; verify proxy/host identity'}
 }
 [pscustomobject][ordered]@{
  IP=$ip;NetworkStatus=$netStatus;Ports=if($n){$n.Ports}else{''};Services=if($n){$n.Services}else{''}
  Computer=if($h){$h.Computer}else{''};OS=if($h){$h.OS}else{''};IIS=$iis;IISVersion=if($h){$h.IISVersion}else{''}
  ASPNET=if($h){$h.ASPNET}else{'Not assessed'};NETFramework=if($h){"3.5: $($h.Net35); 4.x: $($h.Net4); Release: $($h.Release)"}else{'Not assessed'}
  ExpectedKB=if($h){@($h.ExpectedKB)-join ', '}else{''};VerifiedKB=if($h){@($h.InstalledKB.KB|Sort-Object -Unique)-join ', '}else{''}
  PatchStatus=$patch;RebootStatus=$reboot;IOC=$ioc;RiskLevel=$risk
  CollectedAt=if($h){$h.CollectedAt}else{''};LastBoot=if($h){$h.LastBoot}else{''}
  AppPools=if($h){@($h.AppPools)-join ' | '}else{''};Bindings=if($h){@($h.Bindings)-join ' | '}else{''}
  Coverage=if($h){@($h.Coverage)-join ' | '}else{''};Limitations=if($h){@($h.Limitations)-join ' | '}else{'Host collection required; port/banner cannot verify patch or IOC'}
 }
})
$iocs=@(foreach($ip in $scope){$h=$hostMap[$ip];if($h){foreach($hit in @($h.IOCHits)){if($hit){[pscustomobject]@{IP=$ip;Computer=$h.Computer;Type=$hit.Type;Indicator=$hit.Indicator;Evidence=$hit.Evidence;CollectedAt=$h.CollectedAt}}}}})
$summary=@(foreach($level in 'CRITICAL','HIGH','MEDIUM','LOW','UNKNOWN'){[pscustomobject]@{RiskLevel=$level;IPCount=@($assets|Where-Object {$_.RiskLevel -eq $level}).Count;Meaning=switch($level){
 'CRITICAL'{'Exact malicious SHA256 match; isolate using IR process'}
 'HIGH'{'IOC/behavior hit, unresolved IIS patch/reboot, or IIS network candidate requiring verification'}
 'MEDIUM'{'IIS detected; exposure or historical compromise still needs review'}
 'LOW'{'Lower observed exposure; not guaranteed clean'}
 'UNKNOWN'{'Insufficient evidence or not assessed'}
}}})
# Formula injection prevention for CSV/Excel. Never execute or render external data as formulas.
function SafeText($v){$s=[string]$v;if($s -match '^[\s]*[=+\-@]' -or $s -match '^[\t\r\n]'){return "'$s"};return $s}
function Save-Csv($rows,$headers,$path){
 $clean=@(foreach($r in $rows){$d=[ordered]@{};foreach($k in $headers){$d[$k]=SafeText $r.$k};[pscustomobject]$d})
 if($clean.Count){$clean|Export-Csv -LiteralPath $path -NoTypeInformation -Encoding UTF8}else{($headers -join ',')|Set-Content -LiteralPath $path -Encoding UTF8}
}
$assetHeaders=@($assets[0].PSObject.Properties.Name)
$iocHeaders=@('IP','Computer','Type','Indicator','Evidence','CollectedAt')
$summaryHeaders=@('RiskLevel','IPCount','Meaning')
$stamp=Get-Date -Format 'yyyyMMdd-HHmmss'
Save-Csv $assets $assetHeaders (Join-Path $OutputDir "AssetAudit-$stamp.csv")
Save-Csv $iocs $iocHeaders (Join-Path $OutputDir "IOCFindings-$stamp.csv")
Save-Csv $summary $summaryHeaders (Join-Path $OutputDir "Summary-$stamp.csv")
$notes=@([pscustomobject]@{Field='CVE';Value='CVE-2026-142748 NemesIIS'},[pscustomobject]@{Field='Network';Value='192.168.3.0/24 (254 usable IPs)'},[pscustomobject]@{Field='Report generated';Value=(Get-Date).ToString('o')},[pscustomobject]@{Field='Nmap source';Value=[string]$NmapXml},[pscustomobject]@{Field='Host evidence IPs';Value=$hostMap.Count},[pscustomobject]@{Field='Microsoft patch table';Value='https://learn.microsoft.com/dotnet/framework/release-notes/2026/12-08-december-cumulative-update'},[pscustomobject]@{Field='Microsoft IOC guidance';Value='https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/'})
$notes+=@($warnings|ForEach-Object {[pscustomobject]@{Field='Warning';Value=$_}})
Save-Csv $notes @('Field','Value') (Join-Path $OutputDir "Coverage-$stamp.csv")
if($CsvOnly){Write-Host "CSV reports saved to $OutputDir";return}
$excel=$null;$book=$null
try{
 $excel=New-Object -ComObject Excel.Application
 $excel.Visible=$false;$excel.DisplayAlerts=$false
 $book=$excel.Workbooks.Add()
 function Add-Sheet($name,$rows,$headers){
  $sheet=$book.Worksheets.Add([Type]::Missing,$book.Worksheets.Item($book.Worksheets.Count))
  $sheet.Name=$name
  $rCount=$rows.Count+1;$cCount=$headers.Count
  $grid=New-Object 'object[,]' $rCount,$cCount
  for($c=0;$c -lt $cCount;$c++){$grid[0,$c]=$headers[$c]}
  for($r=0;$r -lt $rows.Count;$r++){for($c=0;$c -lt $cCount;$c++){
   if($name -eq 'Summary' -and $headers[$c] -eq 'IPCount'){$grid[($r+1),$c]=[int]$rows[$r].IPCount}
   else{$grid[($r+1),$c]=SafeText $rows[$r].($headers[$c])}
  }}
  $range=$sheet.Range($sheet.Cells.Item(1,1),$sheet.Cells.Item($rCount,$cCount));$range.NumberFormat='@';$range.Value2=$grid
  if($name -eq 'Summary'){$sheet.Columns.Item(2).NumberFormat='0'}
  $range.Font.Name='Calibri';$range.Font.Size=10
  $head=$sheet.Range($sheet.Cells.Item(1,1),$sheet.Cells.Item(1,$cCount))
  $head.Interior.Color=0x503B23;$head.Font.Color=0xFFFFFF;$head.Font.Bold=$true;$head.WrapText=$true;$head.RowHeight=28
  [void]$range.AutoFilter()
  [void]$range.EntireColumn.AutoFit()
  for($c=1;$c -le $cCount;$c++){if($sheet.Columns.Item($c).ColumnWidth -gt 55){$sheet.Columns.Item($c).ColumnWidth=55}}
  $range.WrapText=$true;[void]$range.EntireRow.AutoFit()
  $sheet.Activate();$excel.ActiveWindow.SplitRow=1;$excel.ActiveWindow.FreezePanes=$true
  if($name -eq 'AssetAudit'){
   $idx=[array]::IndexOf($headers,'RiskLevel')+1
   for($r=2;$r -le $rCount;$r++){$cell=$sheet.Cells.Item($r,$idx);switch([string]$cell.Value2){
     'CRITICAL'{$cell.Interior.Color=0xC7C7FF};'HIGH'{$cell.Interior.Color=0xC2DEFF};'MEDIUM'{$cell.Interior.Color=0xC7F4FF};'LOW'{$cell.Interior.Color=0xD9EDD1};'UNKNOWN'{$cell.Interior.Color=0xE5E5E5}
   }}
  }
  [void][Runtime.InteropServices.Marshal]::ReleaseComObject($range)
  [void][Runtime.InteropServices.Marshal]::ReleaseComObject($sheet)
 }
 Add-Sheet 'Summary' $summary $summaryHeaders
 Add-Sheet 'AssetAudit' $assets $assetHeaders
 Add-Sheet 'IOCFindings' $iocs $iocHeaders
 Add-Sheet 'Coverage' $notes @('Field','Value')
 $p=@(Import-Csv (Join-Path $PSScriptRoot 'PatchMatrix.csv'))
 Add-Sheet 'PatchMatrix' $p @('OSBuild','Framework4','KB','Scope')
 while($book.Worksheets.Count -gt 5){$book.Worksheets.Item(1).Delete()}
 $book.Worksheets.Item('Summary').Activate()
 $out=Join-Path (Resolve-Path -LiteralPath $OutputDir).Path "NemesIIS-Security-Audit-$stamp.xlsx"
 $book.SaveAs($out,51)
 Write-Host "Saved Excel report: $out"
} catch {Write-Warning "Excel creation failed: $($_.Exception.Message). CSV reports remain available. Run on Windows with desktop Excel."}
finally{
 if($book){$book.Close($false);[void][Runtime.InteropServices.Marshal]::ReleaseComObject($book)}
 if($excel){$excel.Quit();[void][Runtime.InteropServices.Marshal]::ReleaseComObject($excel)}
 [GC]::Collect();[GC]::WaitForPendingFinalizers()
}


