$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$root=$PSScriptRoot
$settings=Get-Content "$root\connection.json" -Raw -Encoding UTF8|ConvertFrom-Json
$url=$settings.ews
$gateway=$settings.gateway
$alias=$settings.reader
if(([uri]$url).Scheme -ne 'https' -or ([uri]$gateway).Scheme -ne 'https'){throw 'HTTPS required'}
$credential=Import-Clixml "$root\account.xml"
function Read-Folder($address,$folder,$since){
 if($address -notmatch '^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+$' -or $folder -notin 'inbox','junkemail'){throw 'Invalid mailbox'}
 $offset=0
 do{
 $body=@"
<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" xmlns:t="http://schemas.microsoft.com/exchange/services/2006/types" xmlns:m="http://schemas.microsoft.com/exchange/services/2006/messages"><s:Header><t:RequestServerVersion Version="Exchange2013_SP1"/></s:Header><s:Body><m:FindItem Traversal="Shallow"><m:ItemShape><t:BaseShape>IdOnly</t:BaseShape><t:AdditionalProperties><t:FieldURI FieldURI="message:InternetMessageId"/></t:AdditionalProperties></m:ItemShape><m:IndexedPageItemView MaxEntriesReturned="250" Offset="$offset" BasePoint="Beginning"/><m:Restriction><t:IsGreaterThanOrEqualTo><t:FieldURI FieldURI="item:DateTimeReceived"/><t:FieldURIOrConstant><t:Constant Value="$since"/></t:FieldURIOrConstant></t:IsGreaterThanOrEqualTo></m:Restriction><m:ParentFolderIds><t:DistinguishedFolderId Id="$folder"><t:Mailbox><t:EmailAddress>$address</t:EmailAddress></t:Mailbox></t:DistinguishedFolderId></m:ParentFolderIds></m:FindItem></s:Body></s:Envelope>
"@
 $r=Invoke-WebRequest -UseBasicParsing -Method Post -Uri $url -Credential $credential -ContentType 'text/xml; charset=utf-8' -Body $body -TimeoutSec 15 -MaximumRedirection 0
 [xml]$xml=$r.Content
 $code=$xml.SelectSingleNode("//*[local-name()='ResponseCode']").InnerText
 if($code -ne 'NoError'){throw "EWS $code"}
 foreach($id in $xml.SelectNodes("//*[local-name()='InternetMessageId']")){$id.InnerText.Trim().Trim('<','>').ToLowerInvariant()}
 $page=$xml.SelectSingleNode("//*[local-name()='RootFolder']")
 if($page.IncludesLastItemInRange -eq 'true'){break}
 if([int]$page.IndexedPagingOffset -le $offset -or $offset -ge 5000){throw 'EWS page limit'}
 $offset=[int]$page.IndexedPagingOffset
 }while($true)
}
function Grant-Reader($address){
 $folders=@(Get-MailboxFolderStatistics -Identity $address |Where-Object FolderType -in 'Inbox','JunkEmail')
 if($folders.Count -ne 2){throw 'Missing folders'}
 foreach($folder in $folders){
 $id=$address+':'+$folder.FolderPath.Replace('/','\')
 $acl=Get-MailboxFolderPermission -Identity $id -User $alias -ErrorAction SilentlyContinue
 if(!$acl){Add-MailboxFolderPermission -Identity $id -User $alias -AccessRights Reviewer -Confirm:$false|Out-Null;Add-Content "$root\grants.txt" $id -Encoding UTF8}
 elseif(($acl.AccessRights -join ',') -ne 'Reviewer'){throw 'Unexpected folder access'}
 }
}

function Get-Token($id,$address){
 $s=$id.Trim().Trim('<','>').ToLowerInvariant()+[char]10+$address.ToLowerInvariant()
 $sha=[Security.Cryptography.SHA256]::Create()
 try{return [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($s))).Replace('-','').ToLowerInvariant()}finally{$sha.Dispose()}
}
function Track($old,$folder){
 if(!$old){return @{folder=$folder;pending='';label=''}}
 if(!$folder -or $folder -eq $old.folder){$old.pending=''}
 elseif($folder -eq $old.pending){$old.folder=$folder;$old.label=$folder;$old.pending=''}
 else{$old.pending=$folder}
 $old
}
function Write-State($path,$obj){
 $tmp="$path.tmp"
 [IO.File]::WriteAllText($tmp,($obj|ConvertTo-Json -Compress -Depth 6),[Text.UTF8Encoding]::new($false))
 if(Test-Path $path){[IO.File]::Replace($tmp,$path,"$path.old");[IO.File]::Delete("$path.old")}else{[IO.File]::Move($tmp,$path)}
}
$stateFile="$root\state.json"
$old=@{};$next=@{};$labels=@{};$errors=0;$folders=0
if(Test-Path $stateFile){$data=Get-Content $stateFile -Raw -Encoding UTF8|ConvertFrom-Json;foreach($p in $data.psobject.Properties){$old[$p.Name]=$p.Value}}
$targets=Invoke-RestMethod -UseDefaultCredentials -Uri $gateway -MaximumRedirection 0 -TimeoutSec 30
$now=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
$groups=@($targets|Where-Object {$_.k -match '^[a-f0-9]{64}$' -and $_.t -ge ($now-2592000) -and $_.a -match '^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+$'}|Group-Object a)
$known=@{}
if(Test-Path "$root\grants.txt"){Get-Content "$root\grants.txt" -Encoding UTF8|Group-Object {($_ -split ':')[0]}|Where-Object Count -eq 2|ForEach-Object {$known[$_.Name]=$true}}
$ems=$false
foreach($g in $groups){
 $address=$g.Name
 foreach($x in $g.Group){if($old.ContainsKey($x.k)){$next[$x.k]=$old[$x.k]}}
 try{
 if(!$known.ContainsKey($address)){
 if(!$ems){Add-PSSnapin Microsoft.Exchange.Management.PowerShell.SnapIn;$ems=$true}
 $mb=Get-Mailbox -Identity $address
 if($mb.RecipientTypeDetails -ne 'UserMailbox' -or $mb.Alias -eq $alias -or [string]$mb.PrimarySmtpAddress -ne $address){continue}
 $verified=$false
 foreach($x in ($g.Group|Sort-Object t -Descending|Select-Object -First 3)){
 $start=[DateTimeOffset]::FromUnixTimeSeconds([long]$x.t).LocalDateTime.AddMinutes(-2)
 foreach($event in (Get-MessageTrackingLog -EventId DELIVER -Recipients $address -Start $start -End $start.AddHours(1) -ResultSize 500)){
 if($event.MessageId -and (Get-Token $event.MessageId $address) -eq $x.k){$verified=$true;break}
 }
 if($verified){break}
 }
 if(!$verified){throw 'Delivery not confirmed'}
 Grant-Reader $address
 }
 $since=[DateTimeOffset]::FromUnixTimeSeconds([long](($g.Group|Measure-Object t -Minimum).Minimum)-300).UtcDateTime.ToString('yyyy-MM-ddTHH:mm:ssZ')
 $loc=@{}
 foreach($folder in 'inbox','junkemail'){
 $kind=if($folder -eq 'inbox'){'inbox'}else{'junk'}
 foreach($id in (Read-Folder $address $folder $since)){
 $key=Get-Token $id $address
 if($loc.ContainsKey($key)){$loc[$key]=''}else{$loc[$key]=$kind}
 }
 }
 foreach($x in $g.Group){
 $key=$x.k
 if($loc[$key] -or $old.ContainsKey($key)){$next[$key]=Track $old[$key] $loc[$key]}
 }
 $folders++
 }catch{$errors++;Add-Content "$root\errors.log" "$(Get-Date -Format o) line=$($_.InvocationInfo.ScriptLineNumber) type=$($_.Exception.GetType().Name)"}
}
foreach($k in $next.Keys){if($next[$k].label){$labels[$k]=$next[$k].label}}
$report=@{labels=$labels;observed=$next.Count;folders=$folders;errors=$errors}
$body=[Text.Encoding]::UTF8.GetBytes(($report|ConvertTo-Json -Compress -Depth 5))
$r=Invoke-WebRequest -UseBasicParsing -UseDefaultCredentials -Uri $gateway -Method Post -Headers @{'X-MailProxy'='1'} -ContentType 'application/json' -Body $body -TimeoutSec 25 -MaximumRedirection 0
if($r.StatusCode -ne 200){throw 'Post failed'}
Write-State $stateFile $next
Write-State "$root\health.json" @{at=$now;folders=$folders;targets=@($targets).Count;errors=$errors;observed=$next.Count;votes=$labels.Count}
