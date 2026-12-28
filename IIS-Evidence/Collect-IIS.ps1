#requires -Version 5.1
[CmdletBinding()]
param(
 [Parameter(Mandatory)][string]$LogDir,
 [string]$FilePattern='u_ex*.log',
 [string]$FromUtc='', [string]$UntilUtc='',
 [string]$PathPrefix='/', [string]$SiteHost='',
 [ValidateRange(1,10000000)][int]$PerMinute=60,
 [ValidateRange(1,10000000)][int]$DistinctPaths=30,
 [string]$OutputRoot=(Get-Location).Path
)
$ErrorActionPreference='Stop'
$culture=[Globalization.CultureInfo]::InvariantCulture
function Parse-Time([string]$s){
 [datetime]::ParseExact($s,'yyyy-MM-dd HH:mm:ss',$culture,[Globalization.DateTimeStyles]::None)
}
function Safe-Cell([string]$s){
 if($s -match '^[=+@-].+' -or $s -match '^='){return "'"+$s}
 return $s
}
$start=[datetime]::MinValue
$end=[datetime]::MaxValue
if($FromUtc){$start=Parse-Time $FromUtc}
if($UntilUtc){$end=Parse-Time $UntilUtc}
if($start -ge $end){throw 'UntilUtc must be later than FromUtc.'}
$files=@(Get-ChildItem -LiteralPath $LogDir -File -Filter $FilePattern | Sort-Object Name)
if(!$files.Count){throw 'No matching log files. Select one site directory and check FilePattern.'}
$dir=Join-Path $OutputRoot ('IIS-'+[datetime]::UtcNow.ToString('yyyyMMdd-HHmmss')+'-'+[guid]::NewGuid().ToString('N').Substring(0,8))
$raw=Join-Path $dir 'raw'
New-Item -ItemType Directory -Path $raw -Force | Out-Null
Write-Host "Private evidence directory: $dir"
$manifest=Join-Path $dir 'Manifest.csv'
foreach($file in $files){
 $dest=Join-Path $raw $file.Name
 $when=[datetime]::UtcNow.ToString('o')
 $src=[IO.File]::Open($file.FullName,'Open','Read',([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
 try{
  $size=$src.Length
  $left=$size
  $buffer=New-Object byte[] 1048576
  $out=[IO.File]::Open($dest,'CreateNew','Write','None')
  try{
   while($left -gt 0){
    $n=$src.Read($buffer,0,[int][math]::Min([long]$buffer.Length,$left))
    if(!$n){throw "Source truncated during copy: $file"}
    $out.Write($buffer,0,$n)
    $left-=$n
   }
   $after=$src.Length
  } finally {$out.Dispose()}
 } finally {$src.Dispose()}
 $hash=(Get-FileHash -LiteralPath $dest -Algorithm SHA256).Hash
 [pscustomobject]@{Source=$file.FullName;SnapshotStartUTC=$when;LastWriteBeforeUTC=$file.LastWriteTimeUtc.ToString('o');Bytes=$size;SourceBytesAtEnd=$after;CopySHA256=$hash} |
  Export-Csv -LiteralPath $manifest -Append -NoTypeInformation -Encoding UTF8
}
$groups=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
$stats=@{Matched=0;Skipped=0;Filtered=0;FirstSkipped=''}
$uaPattern='(?i)bot\b|crawler|spider|scrapy|python-requests|python-urllib|curl/|wget/|headlesschrome|playwright|selenium|go-http-client|httpclient|aiohttp'
function Read-Requests {
 foreach($file in $files){
  $map=$null
  $ln=0
  foreach($line in [IO.File]::ReadLines((Join-Path $raw $file.Name))){
   $ln++
   if($line -match '^#Fields:\s*(.*)$'){
    $fields=$Matches[1].Trim() -split '\s+'
    $map=@{}
    for($i=0;$i -lt $fields.Count;$i++){$map[$fields[$i]]=$i}
    foreach($key in 'date','time','c-ip','cs-uri-stem'){
     if(!$map.ContainsKey($key)){$map=$null;break}
    }
    if($SiteHost -and $map -and !$map.ContainsKey('cs-host')){$map=$null}
    continue
   }
   if(!$line.Trim() -or $line.StartsWith('#')){continue}
   $v=$line.Trim() -split '\s+'
   $valid=($null -ne $map -and $v.Count -eq $fields.Count)
   if($valid){
    $stamp=$v[$map['date']]+' '+$v[$map['time']]
    $ts=[datetime]::MinValue
    $valid=[datetime]::TryParseExact($stamp,'yyyy-MM-dd HH:mm:ss',$culture,[Globalization.DateTimeStyles]::None,[ref]$ts)
    $ip=$v[$map['c-ip']]
    $path=$v[$map['cs-uri-stem']]
    if($ip -eq '-' -or $path -eq '-'){$valid=$false}
   }
   if(!$valid){
    $stats.Skipped++
    if(!$stats.FirstSkipped){$stats.FirstSkipped="$($file.Name) line $ln"}
    continue
   }
   $site=if($map.ContainsKey('cs-host')){$v[$map['cs-host']].ToLowerInvariant()}else{'-'}
   if($ts -lt $start -or $ts -ge $end -or !$path.StartsWith($PathPrefix,[StringComparison]::OrdinalIgnoreCase) -or ($SiteHost -and $site -ne $SiteHost)){$stats.Filtered++;continue}
   $ua=if($map.ContainsKey('cs(User-Agent)')){$v[$map['cs(User-Agent)']]}else{'-'}
   $status=if($map.ContainsKey('sc-status')){$v[$map['sc-status']]}else{'-'}
   $method=if($map.ContainsKey('cs-method')){$v[$map['cs-method']]}else{'-'}
   $id="$site $ip $ua"
   if(!$groups.ContainsKey($id)){
    $groups[$id]=@{ID=$groups.Count+1;Site=$site;IP=$ip;UA=$ua;First=$stamp;Last=$stamp;Total=0;OK=0;Peak=0;Minute='';Minutes=@{};Paths=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal);Robots=0;Flag=($ua -match $uaPattern)}
   }
   $g=$groups[$id]
   $g.Total++
   $stats.Matched++
   if($stamp -lt $g.First){$g.First=$stamp}
   if($stamp -gt $g.Last){$g.Last=$stamp}
   if($status -match '^2\d\d$'){$g.OK++}
   if($path -eq '/robots.txt'){$g.Robots++}
   [void]$g.Paths.Add($path)
   $minute=$stamp.Substring(0,16)
   $g.Minutes[$minute]++
   if($g.Minutes[$minute] -gt $g.Peak){$g.Peak=$g.Minutes[$minute];$g.Minute=$minute}
   [pscustomobject]@{GroupID=$g.ID;UTC=$stamp;ClientIP=(Safe-Cell $ip);Method=(Safe-Cell $method);Path=(Safe-Cell $path);Status=(Safe-Cell $status);File=(Safe-Cell $file.Name);Line=$ln}
  }
 }
}
Read-Requests | Export-Csv -LiteralPath (Join-Path $dir 'Requests.csv') -NoTypeInformation -Encoding UTF8
$rows=foreach($g in $groups.Values){
 $signals=@()
 if($g.Flag){$signals+='AutomationUA'}
 if($g.Peak -ge $PerMinute){$signals+='HighRate'}
 if($g.Paths.Count -ge $DistinctPaths){$signals+='ManyPaths'}
 [pscustomobject]@{GroupID=$g.ID;Signals=($signals -join '|');SignalCount=$signals.Count;Host=(Safe-Cell $g.Site);ClientIP=(Safe-Cell $g.IP);Requests=$g.Total;HTTP2xx=$g.OK;UniquePaths=$g.Paths.Count;PeakPerMinute=$g.Peak;PeakMinuteUTC=$g.Minute;RobotsTxt=$g.Robots;FirstUTC=$g.First;LastUTC=$g.Last;UserAgent=(Safe-Cell $g.UA)}
}
$rows | Sort-Object SignalCount,Requests -Descending | Export-Csv -LiteralPath (Join-Path $dir 'Summary.csv') -NoTypeInformation -Encoding UTF8
[pscustomobject]@{CompletedUTC=[datetime]::UtcNow.ToString('o');Machine=$env:COMPUTERNAME;Collector=[Environment]::UserName;PowerShell=$PSVersionTable.PSVersion.ToString();ScriptSHA256=(Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash;FilePattern=$FilePattern;FromUTC=$FromUtc;UntilUTCExclusive=$UntilUtc;HostFilter=$SiteHost;PathPrefix=$PathPrefix;RateThreshold=$PerMinute;PathThreshold=$DistinctPaths;Files=$files.Count;Groups=$groups.Count;Stats=$stats} |
 ConvertTo-Json | Set-Content -LiteralPath (Join-Path $dir 'Run.json') -Encoding UTF8
Write-Host "Matched $($stats.Matched), filtered $($stats.Filtered), skipped $($stats.Skipped)."
if($stats.Skipped){Write-Warning "Check #Fields, date/time, incomplete records and host column. First skipped: $($stats.FirstSkipped)"}
if(!$stats.Matched){Write-Warning 'No usable matching requests. No conclusion can be drawn.'}
