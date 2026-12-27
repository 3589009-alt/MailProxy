$ErrorActionPreference='Stop'
Set-Location C:\MailProxy
function Save-Rule($file,$value){
 $dest="C:\MailProxy\rules\$file"
 $temp=$dest+'.new'
 [IO.File]::WriteAllText($temp,$value,[Text.UTF8Encoding]::new($false))
 if(Test-Path $dest){[IO.File]::Replace($temp,$dest,"$dest.bak")}else{[IO.File]::Move($temp,$dest)}
}
function Write-Failure($item){Add-Content rules\updates.log "$(Get-Date -Format o) $item"}
try{
 $status=Get-MpComputerStatus
 if(!$status.AntivirusEnabled -or !$status.RealTimeProtectionEnabled -or $status.AntivirusSignatureAge -gt 3){throw 'Defender unavailable or outdated'}
 Save-Rule 'av.ok' $status.AntivirusSignatureVersion
}catch{Remove-Item rules\av.ok -ErrorAction SilentlyContinue;Write-Failure $_}
try{
 $s=New-Object DirectoryServices.DirectorySearcher
 $s.Filter='(&(proxyAddresses=smtp:*)(|(objectClass=user)(objectClass=group)(objectClass=contact)(objectClass=publicFolder)))'
 $s.PageSize=500
 foreach($k in 'proxyaddresses','objectsid','objectclass','useraccountcontrol','msexchrecipienttypedetails'){[void]$s.PropertiesToLoad.Add($k)}
 $domains=@((Get-Content config.json -Raw -Encoding UTF8|ConvertFrom-Json).domains)
 $override='settings\current.json'
 if(Test-Path $override){
  $mailDomains=(Get-Content $override -Raw -Encoding UTF8|ConvertFrom-Json).values.domains
  if($mailDomains){$domains=@($mailDomains)}
 }
 $users=@{}
 foreach($obj in $s.FindAll()){
  $p=$obj.Properties;$sid=''
  if($p.objectsid -and $p.objectclass -contains 'user' -and !(2 -band [int]$p.useraccountcontrol[0])){$sid=[Security.Principal.SecurityIdentifier]::new([byte[]]$p.objectsid[0],0).Value}
  foreach($addr in $p.proxyaddresses){if($addr -match '^smtp:([^@\s]+@([^@\s]+))$' -and $domains -contains $Matches[2]){$users[$Matches[1].ToLowerInvariant()]=$sid}}
 }
 if($users.Count -lt 1){throw 'AD incomplete'}
 Save-Rule 'users.json' ($users|ConvertTo-Json -Compress)
}catch{Write-Failure $_}
try{
 if(!(Test-Path rules\drop.json) -or (Get-Item rules\drop.json).LastWriteTime -lt (Get-Date).AddHours(-12)){
  $req=Invoke-WebRequest -UseBasicParsing https://www.spamhaus.org/drop/drop_v4.json -TimeoutSec 30
  $body=[Text.Encoding]::UTF8.GetString($req.RawContentStream.ToArray())
  $n=0
  foreach($line in $body.Trim().Split([char]10)){$item=ConvertFrom-Json $line;if($item.cidr -match '^\d+\.\d+\.\d+\.\d+/\d+$'){$n++}}
  if($n -lt 100){throw 'Incomplete Spamhaus DROP'}
  Save-Rule 'drop.json' $body.Trim()
 }
}catch{Write-Failure $_}
try{
 if(!(Test-Path rules\disposable.txt) -or (Get-Item rules\disposable.txt).LastWriteTime -lt (Get-Date).AddDays(-1)){
  $req=Invoke-WebRequest -UseBasicParsing https://raw.githubusercontent.com/disposable-email-domains/disposable-email-domains/main/disposable_email_blocklist.conf -TimeoutSec 30
  $body=[Text.Encoding]::UTF8.GetString($req.RawContentStream.ToArray())
  $names=@($body.Split([char]10)|ForEach-Object {$_.Trim().ToLowerInvariant()}|Where-Object {$_ -match '^[a-z0-9.-]+\.[a-z0-9-]+$'})
  if($names.Count -lt 1000 -or $names.Count -gt 100000){throw 'Invalid domain list'}
  Save-Rule 'disposable.txt' ($names -join [char]10)
 }
}catch{Write-Failure $_}
if((Get-MpComputerStatus).AntivirusSignatureLastUpdated -lt (Get-Date).AddHours(-24)){try{Update-MpSignature}catch{Write-Failure $_}}




