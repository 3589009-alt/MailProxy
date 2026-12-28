#Requires -RunAsAdministrator
param([switch]$Check)
$ErrorActionPreference='Stop'
$env:PSModulePath="$env:windir\System32\WindowsPowerShell\v1.0\Modules;$env:ProgramFiles\WindowsPowerShell\Modules"
Add-Type -AssemblyName System.Security
$root='C:\MailProxy'
$panel=Join-Path ([Environment]::GetFolderPath('ProgramFiles')) MailProxy
Set-Location $root
$net="$env:windir\System32\netsh.exe"
$app='{30a22b6e-0692-4863-91c3-66fa9b304b8e}'
function Read-Text($path){(Get-Content -LiteralPath $path -Raw -Encoding UTF8).Trim()}
function Name-Valid([string]$name){
 if($name.Length -gt 253 -or $name -notmatch '^[a-z0-9.-]+\.[a-z][a-z0-9-]*$' -or [Uri]::CheckHostName($name) -ne 'Dns'){throw "Проверьте DNS-имя $name"}
}
function Get-Gateway{
 $cfg=Read-Text config.json|ConvertFrom-Json
 if(Test-Path settings\current.json){
  $v=(Read-Text settings\current.json|ConvertFrom-Json).values
  foreach($key in 'host','domains','listen','private_listen','stage'){
   if($v.psobject.Properties[$key]){$cfg|Add-Member NoteProperty $key $v.$key -Force}
  }
 }
 $cfg
}
function Read-Binding($endpoint){
 $s=& $net http show sslcert "ipport=$endpoint"|Out-String
 if($LASTEXITCODE -or !$s.Contains($app) -or $s -notmatch '(?im):\s*([0-9a-f]{40})\s*$'){throw "Нет привязки MailProxy для $endpoint"}
 $Matches[1].ToUpperInvariant()
}
function Invoke-HttpConfig {
 $err=& $net http @args 2>&1|Out-String
 if($LASTEXITCODE){throw $err}
}
function Read-Web {
 $h=Read-Text web.host
 $p=Read-Text web.port
 $ep=Read-Text binding.created
 $url="https://$($h):$p/"
 Name-Valid $h
 if($p -notin '8443','8444' -or $ep -notmatch "^[0-9.]+:$p$" -or (Read-Text url.created) -ne $url -or (& $net http show urlacl "url=$url"|Out-String) -notmatch 'NT SERVICE\\MailProxyWeb'){throw 'Не подтверждена принадлежность привязки MailProxy.'}
 [pscustomobject]@{Dns=$h;Port=$p;Endpoint=$ep;Url=$url;Hash=(Read-Binding $ep)}
}
function Test-WebTls($ip,$p,$dns,$hash){
 $tcp=[Net.Sockets.TcpClient]::new($ip,[int]$p)
 try{
  $tcp.ReceiveTimeout=6000;$tcp.SendTimeout=6000
  $ssl=[Net.Security.SslStream]::new($tcp.GetStream())
  $ssl.AuthenticateAsClient($dns)
  if($ssl.RemoteCertificate.GetCertHashString() -ne $hash){throw 'HTTPS вернул другой сертификат'}
  $req=[Text.Encoding]::ASCII.GetBytes("GET /settings HTTP/1.1`r`nHost: $($dns):$p`r`nConnection: close`r`n`r`n")
  $ssl.Write($req,0,$req.Length)
  if([IO.StreamReader]::new($ssl).ReadLine() -notmatch '^HTTP/1\.[01] (401|200) '){throw 'Портал не отвечает'}
 }finally{$tcp.Dispose()}
}
function Get-Choice($id,$dns){
 Name-Valid $dns
 if($id -isnot [string] -or $id -notmatch '^[A-F0-9]{40}\z'){throw 'Выберите сертификат'}
 $cert=Get-Item "Cert:\LocalMachine\My\$id"
 if(!$cert.HasPrivateKey -or $cert.NotAfter -le (Get-Date) -or $cert.NotBefore -gt (Get-Date) -or $cert.DnsNameList.Unicode -notcontains $dns){throw "Нужен действующий сертификат с закрытым ключом и именем $dns"}
 $cert
}
function Apply-Web($data,$web,$job){
 $h=$data.name.Trim().ToLowerInvariant()
 $ip=[string]$data.address;$p=[string]$data.port
 if($ip -notmatch '^[0-9.]+\z' -or $p -notin '8443','8444'){throw 'Проверьте адрес и порт'}
 if($data.name -isnot [string] -or $data.address -isnot [string] -or $data.port -isnot [string]){throw 'Bad endpoint'}
 if($h -notmatch '^[a-z0-9.-]+\z'){throw 'Проверьте имя портала'}
 $cert=Get-Choice $data.hash $h
 $hash=$cert.Thumbprint
 $ep="$($ip):$p";$url="https://$($h):$p/"
 if($p -notin '8443','8444' -or !$ip -or !(Get-NetIPAddress -IPAddress $ip -AddressFamily IPv4)){throw 'Выберите локальный IPv4 и порт'}
 if([Net.Dns]::GetHostAddresses($h).IPAddressToString -notcontains $ip){throw 'Сначала добавьте запись A для адреса портала.'}
 $old=Read-Web
 if($old.Hash -ne $web.Hash -or $old.Url -ne $web.Url -or $old.Endpoint -ne $web.Endpoint){throw 'Привязка изменилась. Обновите данные.'}
 $move=$ep -ne $old.Endpoint;$rename=$url -ne $old.Url
 if(!$move -and !$rename -and $hash -eq $old.Hash){throw 'Изменений нет'}
 if($move){
  & $net http show sslcert "ipport=$ep"|Out-Null
  if(!$LASTEXITCODE -or (Get-NetTCPConnection -State Listen -LocalPort $p -ErrorAction Ignore|Where-Object {$_.LocalAddress -in $ip,'::','0.0.0.0' -and $_.OwningProcess -ne 4})){throw 'Адрес занят'}
 }
 if($rename -and (& $net http show urlacl "url=$url"|Out-String).Contains($url)){throw 'URL уже зарезервирован'}
 $files=@{'web.host'=$h;'web.port'=$p;'binding.created'=$ep;'url.created'=$url;"$panel\portal.host"=$h;"$panel\portal.port"=$p}
 $prior=@{}
 foreach($k in $files.Keys){$prior[$k]=Read-Text $k}
 $added=$reserved=$changed=$removedUrl=$removedIp=$false
 Stop-Service MailProxyWeb
 try{
  if($rename){Invoke-HttpConfig add urlacl "url=$url" 'user=NT SERVICE\MailProxyWeb';$reserved=$true}
  if($move){Invoke-HttpConfig add sslcert "ipport=$ep" "certhash=$hash" "appid=$app" certstorename=MY;$added=$true}
  elseif($hash -ne $old.Hash){Invoke-HttpConfig update sslcert "ipport=$ep" "certhash=$hash" "appid=$app" certstorename=MY;$changed=$true}
  foreach($k in $files.Keys){Set-Content -LiteralPath $k -Value $files[$k] -Encoding ASCII}
  Start-Service MailProxyWeb
  Start-Sleep 2
  Test-WebTls $ip $p $h $hash
  Wait-Browser $job
  if($rename){Invoke-HttpConfig delete urlacl "url=$($old.Url)";$removedUrl=$true}
  if($move){Invoke-HttpConfig delete sslcert "ipport=$($old.Endpoint)";$removedIp=$true}
 }catch{
  $why=$_.Exception.Message
  Stop-Service MailProxyWeb -ErrorAction SilentlyContinue
  foreach($k in $prior.Keys){Set-Content -LiteralPath $k -Value $prior[$k] -Encoding ASCII}
  if($removedUrl){Invoke-HttpConfig add urlacl "url=$($old.Url)" 'user=NT SERVICE\MailProxyWeb'}
  if($removedIp){Invoke-HttpConfig add sslcert "ipport=$($old.Endpoint)" "certhash=$($old.Hash)" "appid=$app" certstorename=MY}
  if($changed){Invoke-HttpConfig update sslcert "ipport=$ep" "certhash=$($old.Hash)" "appid=$app" certstorename=MY}
  if($added){Invoke-HttpConfig delete sslcert "ipport=$ep"}
  if($reserved){Invoke-HttpConfig delete urlacl "url=$url"}
  Start-Service MailProxyWeb
  throw "Возвращены предыдущие параметры HTTPS. $why"
 }
}
function Apply-Smtp($data){
 $cfg=Get-Gateway
 $cert=Get-Choice $data.hash $cfg.host
 $old=[Security.Cryptography.X509Certificates.X509Certificate2]::new("$root\rules\server.cer")
 if($data.previous -ne $old.Thumbprint -or $data.hostName -ne $cfg.host){throw 'Настройки SMTP изменились. Обновите данные.'}
 if($cert.Thumbprint -eq $old.Thumbprint){throw 'Сертификат уже используется'}
 $secret=ConvertTo-SecureString (Read-Text rules\password) -AsPlainText -Force
 $bytes=$cert.Export([Security.Cryptography.X509Certificates.X509ContentType]::Pfx,$secret)
 $pfx="$root\rules\server.pfx";$cer="$root\rules\server.cer"
 $backup=[IO.File]::ReadAllBytes($pfx)
 $svc=Get-CimInstance Win32_Service -Filter "Name='MailProxy'"
 if($svc.State -ne 'Running' -or (Get-NetTCPConnection -OwningProcess $svc.ProcessId -State Established -ErrorAction Ignore)){throw 'Служба остановлена или активны соединения. Повторите позже.'}
 Stop-Service MailProxy
 try{
  [IO.File]::WriteAllBytes($pfx,$bytes)
  [IO.File]::WriteAllBytes($cer,$cert.RawData)
  Start-Service MailProxy
  Start-Sleep 3
  if((Get-Service MailProxy).Status -ne 'Running'){throw 'Ошибка запуска SMTP'}
 }catch{
  $why=$_.Exception.Message
  Stop-Service MailProxy -ErrorAction Ignore
  [IO.File]::WriteAllBytes($pfx,$backup)
  [IO.File]::WriteAllBytes($cer,$old.RawData)
  Start-Service MailProxy
  throw "Возвращён прежний сертификат SMTP. $why"
 }finally{$secret.Dispose();[Array]::Clear($bytes,0,$bytes.Length);[Array]::Clear($backup,0,$backup.Length)}
}

function Get-CertInfo($c){
 [pscustomobject]@{hash=$c.Thumbprint;subject=$c.Subject;names=@($c.DnsNameList.Unicode);until=$c.NotAfter.ToUniversalTime().ToString('o');valid=($c.NotBefore -le (Get-Date) -and $c.NotAfter -gt (Get-Date))}
}
function Get-State{
 $w=Read-Web
 $cfg=Get-Gateway
 $smtp=[Security.Cryptography.X509Certificates.X509Certificate2]::new("$root\rules\server.cer")
 $list=@(Get-ChildItem Cert:\LocalMachine\My|Where-Object {$_.HasPrivateKey -and $_.DnsNameList -and ($_.EnhancedKeyUsageList.Count -eq 0 -or $_.EnhancedKeyUsageList.ObjectId -contains '1.3.6.1.5.5.7.3.1' -or $_.Thumbprint -in $w.Hash,$smtp.Thumbprint)}|Sort-Object NotAfter -Descending|ForEach-Object {Get-CertInfo $_})
 [pscustomobject]@{web=$w;smtp=(Get-CertInfo $smtp);hostName=$cfg.host;ips=@((Get-NetIPAddress -AddressFamily IPv4 -AddressState Preferred).IPAddress);certs=$list;zones=@((Read-Text config.json|ConvertFrom-Json).domains)}
}
function Add-Certificate($data){
 if($data.name -isnot [string] -or $data.exportable -isnot [bool]){throw "Bad input"}
 if($data.pfx -isnot [string] -or $data.password -isnot [string] -or !$data.password -or $data.password.Length -gt 1024){throw 'Нужен PFX с паролем'}
 $bytes=[Convert]::FromBase64String($data.pfx)
 if($bytes.Length -gt 1048576){throw 'Максимальный размер файла 1 МиБ'}
 $pass=ConvertTo-SecureString $data.password -AsPlainText -Force
 $cfg=Get-Gateway
 $store=[Security.Cryptography.X509Certificates.X509Store]::new('My','LocalMachine')
 try{
  $tmp=[Security.Cryptography.X509Certificates.X509Certificate2]::new($bytes,$pass,[Security.Cryptography.X509Certificates.X509KeyStorageFlags]::EphemeralKeySet)
  if(!$tmp.HasPrivateKey -or $tmp.NotBefore -gt (Get-Date) -or $tmp.NotAfter -le (Get-Date) -or !$tmp.DnsNameList){throw 'Недействительный сертификат'}
  if($tmp.Extensions|Where-Object {$_.Oid.Value -eq '2.5.29.19' -and $_.CertificateAuthority}){throw 'Сертификаты УЦ запрещены'}
  $allowed=@($cfg.host,(Read-Text web.host))
  if($data.name){Name-Valid $data.name;$allowed+=$data.name}
  if(!($tmp.DnsNameList.Unicode|Where-Object {$_ -in $allowed})){throw 'Сертификат не соответствует имени сервера'}
  if(Test-Path "Cert:\LocalMachine\My\$($tmp.Thumbprint)"){throw 'Уже установлен'}
  $flags=[Security.Cryptography.X509Certificates.X509KeyStorageFlags]'MachineKeySet, PersistKeySet'
  if($data.exportable -eq $true){$flags=$flags -bor [Security.Cryptography.X509Certificates.X509KeyStorageFlags]::Exportable}
  $cert=[Security.Cryptography.X509Certificates.X509Certificate2]::new($bytes,$pass,$flags)
  $store.Open('ReadWrite')
  $store.Add($cert)
  $cert.Thumbprint
 }catch{throw 'Не удалось импортировать сертификат. Проверьте пароль, срок, DNS-имя, наличие ключа и дубликаты.'}
 finally{$store.Close();$pass.Dispose();[Array]::Clear($bytes,0,$bytes.Length);if($tmp){$tmp.Dispose()};if($cert){$cert.Dispose()}}
}
function Read-Dns($data){
 $zone=[string]$data.zone
 Name-Valid $zone
 if($zone -notin @((Read-Text config.json|ConvertFrom-Json).domains)){throw 'Зона не разрешена'}
 $source=@('@ A','@ AAAA','@ MX','@ TXT','_dmarc TXT','mail A','autodiscover A')
 $h=(Read-Text web.host)
 if($h.EndsWith('.'+$zone)){$source+=($h.Substring(0,$h.Length-$zone.Length-1)+' A')}
 if(Test-Path dns-view.json){
  $custom=Read-Text dns-view.json|ConvertFrom-Json
  if($custom.zone -eq $zone){$source=@($custom.records)}
 }
 if($data.name){$source=@("$($data.name) $($data.type)")}
 $rows=foreach($spec in $source|Select-Object -Unique -First 48){
  if($spec -notmatch '^(@|[a-z0-9_][a-z0-9._-]{0,180}) (A|AAAA|CNAME|MX|TXT)\z'){throw 'Проверьте тип и относительное имя записи'}
  $owner=$Matches[1];$type=$Matches[2]
  $fq=if($owner -eq '@'){$zone}else{"$owner.$zone"}
  if($fq.Contains('..')){throw 'Некорректное имя'}
  try{
   $records=@(Resolve-DnsName -Name "$fq." -Type $type -DnsOnly -NoHostsFile -QuickTimeout -ErrorAction Stop|Where-Object {$_.Section -eq 'Answer' -and $_.Name.TrimEnd('.') -eq $fq -and $_.Type -in $type,'CNAME'})
   if(!$records){throw 'no answer'}
   foreach($record in $records){
    $val=switch([string]$record.Type){
     'MX' {"$($record.Preference) $($record.NameExchange)"}
     'TXT' {$record.Strings -join ''}
     'CNAME' {$record.NameHost}
     default{$record.IPAddress}
    }
    [pscustomobject]@{name=$owner;type=[string]$record.Type;value=$val;ttl=$record.TTL}
   }
  }catch{[pscustomobject]@{name=$owner;type=$type;value='Нет ответа';ttl=$null}}
 }
 [pscustomobject]@{records=@($rows);zone=$zone}
}
$inbox="$root\system-in";$outbox="$root\system-out"
function Get-JobData($file){
 if($file.Name -notmatch '^[0-9a-f]{32}\.job\z' -or $file.Length -gt 2100000 -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Bad envelope'}
 $plain=[Security.Cryptography.ProtectedData]::Unprotect([IO.File]::ReadAllBytes($file.FullName),$null,'LocalMachine')
 try{$j=[Text.Encoding]::UTF8.GetString($plain)|ConvertFrom-Json}finally{[Array]::Clear($plain,0,$plain.Length)}
 if($j.id -cne $file.BaseName -or $j.sid -notmatch '^S-1-5-21-(\d+-){3}\d+\z' -or [math]::Abs([DateTimeOffset]::UtcNow.ToUnixTimeSeconds()-[long]$j.time) -gt 90){throw 'Stale or malformed request'}
 $j
}
function Complete-Request($j,$ok,$result){
 $json=@{sid=$j.sid;ok=$ok;result=$result}|ConvertTo-Json -Compress -Depth 8
 $dest="$outbox\$($j.id).json"
 [IO.File]::WriteAllText("$dest.tmp",$json,[Text.UTF8Encoding]::new($false))
 [IO.File]::Move("$dest.tmp",$dest)
 Add-Content "$root\system-events.log" "$(Get-Date -Format o) $($j.sid) $($j.id) $($j.data.op) success=$ok" -Encoding UTF8
}
function Wait-Browser($request){
 $end=(Get-Date).AddSeconds(90)
 while((Get-Date) -lt $end){
  foreach($file in Get-ChildItem -LiteralPath $inbox -Filter '*.job' -File){
   $reply=$null
   try{
    $reply=Get-JobData $file
    if($reply.sid -eq $request.sid -and $reply.data.op -eq 'confirm' -and $reply.data.id -eq $request.id){
     Complete-Request $reply $true 'Подтверждение получено'
     return
    }
    Complete-Request $reply $false 'Ожидается подтверждение нового адреса HTTPS'
   }finally{Remove-Item -LiteralPath $file.FullName -ErrorAction Ignore}
  }
  Start-Sleep -Milliseconds 350
 }
 throw 'Браузер не подтвердил адрес за 90 секунд'
}
function Test-Operator([string]$sid){
 $locals=@((Get-LocalGroupMember -SID S-1-5-32-544 -ErrorAction SilentlyContinue).SID.Value)
 if($locals -contains $sid){return $true}
 $domain=Read-Text domain.sid
 if(!$domain -or $domain -notmatch '^S-1-5-21-(\d+-){3}512\z' -or !$sid.StartsWith($domain.Substring(0,$domain.Length-3))){return $false}
 $entry=[ADSI]"LDAP://<SID=$sid>"
 try{
  $entry.RefreshCache(@('tokenGroups'))
  $groups=@($entry.Properties['tokenGroups']|ForEach-Object {[Security.Principal.SecurityIdentifier]::new([byte[]]$_,0).Value})
  return ($domain -in $groups -or @($groups|Where-Object {$_ -in $locals}).Count -gt 0)
 }finally{$entry.Dispose()}
}
function Process-Request($file){
 $j=$null
 try{
  $j=Get-JobData $file
  Remove-Item -LiteralPath $file.FullName -ErrorAction Stop
  if(Test-Path -LiteralPath "$outbox\$($j.id).json"){return}
  if(!(Test-Operator $j.sid)){throw "Недостаточно прав на сервере"}
  $d=$j.data
  if($d.op -isnot [string] -or $d.op -notmatch '^(state|dns|https|smtp|confirm|import)\z'){throw "Unknown operation"}
  $result=switch -Exact ($d.op){
   'state' {Get-State}
   'dns' {Read-Dns $d}
   'https' {
    if($d.previous.Hash -isnot [string] -or $d.previous.Url -isnot [string] -or $d.previous.Endpoint -isnot [string]){throw 'Нужна текущая привязка'}
    Apply-Web $d $d.previous $j
    'HTTPS обновлён'
   }
   'smtp' {Apply-Smtp $d;'Сертификат SMTP обновлён'}
   'import' {Add-Certificate $d}
   'confirm' {throw 'Нет ожидающего подтверждения'}
   default{throw 'Операция недоступна'}
  }
  Complete-Request $j $true $result
 }catch{
  $err=$_.Exception.Message
  if($j -and !(Test-Path -LiteralPath "$outbox\$($j.id).json")){
   if($j.data.op -eq 'import'){$err='Не удалось импортировать PFX. Проверьте пароль, имя, срок и отсутствие дубликата.'}
   Complete-Request $j $false $err
  }else{Add-Content "$root\system-events.log" "$(Get-Date -Format o) invalid job" -Encoding UTF8}
 }finally{if(Test-Path -LiteralPath $file.FullName){Remove-Item -LiteralPath $file.FullName -ErrorAction Ignore}}
}
if($Check){
 $state=Get-State
 "certs=$($state.certs.Count) web=$($state.web.Url) smtp=$($state.smtp.hash)"
 $dns=Read-Dns @{zone=$state.zones[0]}
 $dns.records|Group-Object type|Format-Table Name,Count
 return
}
$watch=[IO.FileSystemWatcher]::new($inbox,'*.job')
$clean=Get-Date
while($true){
 try{
  foreach($file in Get-ChildItem -LiteralPath $inbox -Filter '*.job' -File|Sort-Object CreationTimeUtc){Process-Request $file}
  if((Get-Date) -ge $clean){
   Get-ChildItem -LiteralPath $outbox -Filter '*.json' -File|Where-Object {$_.LastWriteTime -lt (Get-Date).AddMinutes(-10)}|Remove-Item
   $clean=(Get-Date).AddMinutes(5)
  }
  [void]$watch.WaitForChanged([IO.WatcherChangeTypes]'Renamed,Created',1000)
 }catch{Start-Sleep 1}
}
