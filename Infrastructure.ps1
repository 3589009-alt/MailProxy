#Requires -RunAsAdministrator
param([switch]$Check)
$ErrorActionPreference='Stop'
$env:PSModulePath="$env:windir\System32\WindowsPowerShell\v1.0\Modules;$env:ProgramFiles\WindowsPowerShell\Modules"
Add-Type -AssemblyName System.Windows.Forms,System.Drawing
[Windows.Forms.Application]::EnableVisualStyles()
$root='C:\MailProxy'
$panel=Join-Path ([Environment]::GetFolderPath('ProgramFiles')) MailProxy
Set-Location $root
$net="$env:windir\System32\netsh.exe"
$app='{30a22b6e-0692-4863-91c3-66fa9b304b8e}'
function Read-Text($path){(Get-Content -LiteralPath $path -Raw -Encoding UTF8).Trim()}
function Confirm-Change($message){
 [Windows.Forms.MessageBox]::Show($form,$message,'MailProxy • Подтверждение','YesNo','Warning','Button2') -eq 'Yes'
}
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
function Get-Choice($box,$dns){
 Name-Valid $dns
 if($box.SelectedIndex -lt 0){throw 'Выберите сертификат'}
 $id=$certs[$box.SelectedIndex].Thumbprint
 $cert=Get-Item "Cert:\LocalMachine\My\$id"
 if(!$cert.HasPrivateKey -or $cert.NotAfter -le (Get-Date) -or $cert.NotBefore -gt (Get-Date) -or $cert.DnsNameList.Unicode -notcontains $dns){throw "Нужен действующий сертификат с закрытым ключом и именем $dns"}
 $cert
}
function Apply-Web{
 $h=$webName.Text.Trim().ToLowerInvariant()
 $ip=$address.Text;$p=$port.Text
 $cert=Get-Choice $webCert $h
 $hash=$cert.Thumbprint
 $ep="$($ip):$p";$url="https://$($h):$p/"
 if($p -notin '8443','8444' -or !$ip -or !(Get-NetIPAddress -IPAddress $ip -AddressFamily IPv4)){throw 'Выберите локальный IPv4 и порт'}
 if([Net.Dns]::GetHostAddresses($h).IPAddressToString -notcontains $ip){throw 'Сначала добавьте запись A для адреса портала.'}
 if(!(Get-Service MailProxyWeb -ErrorAction Ignore)){
  if(Confirm-Change "Установить портал $url с сертификатом $hash на $ep ?"){
   & C:\MailProxy\Portal.ps1 -PortalHost $h -Address $ip -Port $p -Thumbprint $hash
  }
  return
 }
 $old=Read-Web
 if($old.Hash -ne $web.Hash -or $old.Url -ne $web.Url -or $old.Endpoint -ne $web.Endpoint){throw 'Привязка изменилась. Обновите данные.'}
 $move=$ep -ne $old.Endpoint;$rename=$url -ne $old.Url
 if(!$move -and !$rename -and $hash -eq $old.Hash){throw 'Изменений нет'}
 if($move){
  & $net http show sslcert "ipport=$ep"|Out-Null
  if(!$LASTEXITCODE -or (Get-NetTCPConnection -State Listen -LocalPort $p -ErrorAction Ignore|Where-Object {$_.LocalAddress -in $ip,'::','0.0.0.0' -and $_.OwningProcess -ne 4})){throw 'Адрес занят'}
 }
 if($rename -and (& $net http show urlacl "url=$url"|Out-String).Contains($url)){throw 'URL уже зарезервирован'}
 if(!(Confirm-Change "Перезапустить веб-портал?`n$($old.Url) → $url`n$ep`n$hash`nПроверьте правила брандмауэра.")){return}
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
function Apply-Smtp{
 $cfg=Get-Gateway
 $cert=Get-Choice $smtpCert $cfg.host
 $old=[Security.Cryptography.X509Certificates.X509Certificate2]::new("$root\rules\server.cer")
 if($cert.Thumbprint -eq $old.Thumbprint){throw 'Сертификат уже используется'}
 if(!(Confirm-Change "Заменить сертификат SMTP для $($cfg.host) и перезапустить MailProxy?`n$($old.Thumbprint) → $($cert.Thumbprint)")){return}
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
$dnsWork={
 param($zone,$op,$before,$after)
 $ErrorActionPreference='Stop'
 Import-Module DnsServer
 function Row($r){
  $d=$r.RecordData;$prio=0
  $value=switch([string]$r.RecordType){
   'A' {$d.IPv4Address.IPAddressToString}
   'AAAA' {$d.IPv6Address.IPAddressToString}
   'MX' {$prio=$d.Preference;$d.MailExchange}
   'CNAME' {$d.HostNameAlias}
   'TXT' {$d.DescriptiveText -join ''}
   default{return}
  }
  [pscustomobject]@{Name=$r.HostName;Type=[string]$r.RecordType;Value=$value;Priority=[int]$prio;TTL=[int]$r.TimeToLive.TotalSeconds}
 }
 function Same($a,$b){
  $a.Name -eq $b.Name -and $a.Type -eq $b.Type -and $a.Value -ceq $b.Value -and $a.Priority -eq $b.Priority -and $a.TTL -eq $b.TTL
 }
 if($op -eq 'List'){
  Get-DnsServerResourceRecord -ZoneName $zone|ForEach-Object {Row $_}
  return
 }
 if($op -in 'Edit','Remove'){
  $found=@(Get-DnsServerResourceRecord -ZoneName $zone -Name $before.Name -RRType $before.Type|Where-Object {Same (Row $_) $before})
  if($found.Count -ne 1){throw 'Запись изменилась. Обновите список.'}
  $old=$found[0]
  if($op -eq 'Remove'){
   Remove-DnsServerResourceRecord -ZoneName $zone -InputObject $old -Force
   return
  }
  if($after.Type -ne $before.Type -or $before.Name -ne $after.Name){throw 'Имя и тип нельзя менять при правке. Добавьте новую запись.'}
  $new=$old.Clone()
  $new.TimeToLive=[TimeSpan]::FromSeconds($after.TTL)
  switch($after.Type){
   'A' {$new.RecordData.IPv4Address=[ipaddress]$after.Value}
   'AAAA' {$new.RecordData.IPv6Address=[ipaddress]$after.Value}
   'MX' {$new.RecordData.MailExchange=$after.Value;$new.RecordData.Preference=[uint16]$after.Priority}
   'CNAME' {$new.RecordData.HostNameAlias=$after.Value}
   'TXT' {$new.RecordData.DescriptiveText=[string[]]@($after.Value)}
   default{throw 'Тип не поддерживается'}
  }
  Set-DnsServerResourceRecord -ZoneName $zone -OldInputObject $old -NewInputObject $new
 }elseif($op -eq 'Add'){
  $opts=@{Name=$after.Name;ZoneName=$zone;TimeToLive=[TimeSpan]::FromSeconds($after.TTL)}
  switch($after.Type){
   'A' {Add-DnsServerResourceRecordA @opts -IPv4Address $after.Value}
   'AAAA' {Add-DnsServerResourceRecordAAAA @opts -IPv6Address $after.Value}
   'MX' {Add-DnsServerResourceRecordMX @opts -Preference $after.Priority -MailExchange $after.Value}
   'CNAME' {Add-DnsServerResourceRecordCName @opts -HostNameAlias $after.Value}
   'TXT' {Add-DnsServerResourceRecord @opts -Txt -DescriptiveText $after.Value}
   default{throw 'Тип не поддерживается'}
  }
 }
}
function Dns-Request($op,$before,$after){
 $dc=$server.Text.Trim();$z=$zone.Text.Trim()
 Name-Valid $dc;Name-Valid $z
 $opts=@{ComputerName=$dc;Authentication='Kerberos';ScriptBlock=$dnsWork;ArgumentList=@($z,$op,$before,$after);ErrorAction='Stop'}
 if($other.Checked){
  $cred=Get-Credential -Message "Оператор Windows DNS на $dc"
  if(!$cred){throw 'Вход отменён'}
  $opts.Credential=$cred
 }
 Invoke-Command @opts
}
function Refresh-Dns{
 $list.Items.Clear()
 $script:target=''
 $rows=@(Dns-Request List $null $null|Sort-Object Name,Type)
 foreach($row in $rows){
  $item=$list.Items.Add($row.Name)
  foreach($field in 'Type','Value','Priority','TTL'){[void]$item.SubItems.Add([string]$row.$field)}
  $item.Tag=$row
 }
 $script:target="$($server.Text)/$($zone.Text)"
 $status.Text="Загружено записей • $($rows.Count)    $target"
}
function Get-Entry{
 $name=$owner.Text.Trim();$type=$kind.Text;$data=$value.Text.Trim();$pref=0
 if($name -ne '@' -and ($name -notmatch '^[a-z0-9_][a-z0-9_.-]*$' -or $name.Contains('..') -or $name.EndsWith('.') -or $name.EndsWith('.'+$zone.Text))){throw 'Укажите относительное имя записи или @'}
 if($type -in 'A','AAAA'){
  $addr=[ipaddress]::Parse($data)
  if(($type -eq 'A') -ne ($addr.AddressFamily -eq 'InterNetwork')){throw 'Проверьте семейство IP'}
  $data=$addr.IPAddressToString
 }elseif($type -in 'MX','CNAME'){
  $data=$data.TrimEnd('.');Name-Valid $data;$data+='.'
  if($type -eq 'MX'){$pref=[int]$priority.Value}
 }elseif(!$data -or [Text.Encoding]::UTF8.GetByteCount($data) -gt 255){throw 'TXT должен содержать от 1 до 255 байтов'}
 [pscustomobject]@{Name=$name;Type=$type;Value=$data;Priority=$pref;TTL=[int]$ttl.Value}
}
function Change-Dns($op){
 if(!$target -or $target -ne "$($server.Text)/$($zone.Text)"){throw 'Сначала загрузите зону'}
 $before=$null;$after=$null
 if($op -eq 'Undo'){
  if(!$undo -or $undo.Target -ne $target){throw 'Нет операции для отмены в этой зоне'}
  $op=$undo.Op;$before=$undo.Before;$after=$undo.After
 }else{
  if($op -ne 'Add'){
   if($list.SelectedItems.Count -ne 1){throw 'Выберите одну запись'}
   $before=$list.SelectedItems[0].Tag
  }
  if($op -ne 'Remove'){$after=Get-Entry}
 }
 $verb=@{Add='Добавить';Remove='Удалить';Edit='Изменить'}[$op]
 $message="$verb запись на $target ?"
 if($before){$message+="`nБыло • $($before.Name) $($before.Type) $($before.Value)   MX=$($before.Priority) TTL=$($before.TTL)"}
 if($after){$message+="`nСтанет • $($after.Name) $($after.Type) $($after.Value)   MX=$($after.Priority) TTL=$($after.TTL)"}
 if(!(Confirm-Change $message)){return}
 Dns-Request $op $before $after
 $script:undo=@{Target=$target;Before=$after;After=$before;Op=@{Add='Remove';Remove='Add';Edit='Edit'}[$op]}
 Refresh-Dns
}
function Control($parent,$class,$caption,$x,$y,$width,$height=29){
 $c=New-Object "System.Windows.Forms.$class"
 $c.SetBounds($x,$y,$width,$height)
 $c.Text=$caption
 $parent.Controls.Add($c)
 return $c
}
function Label($tab,$caption,$x,$y,$w=760){[void](Control $tab Label $caption $x $y $w 26)}
function Field($tab,$caption,$x,$y,$w,$class='TextBox'){
 Label $tab $caption $x $y $w
 $c=Control $tab $class '' $x ($y+25) $w
 if($class -eq 'ComboBox'){$c.DropDownStyle='DropDownList'}
 $c
}
function Button($tab,$caption,$x,$y,$w,$fn){
 $b=Control $tab Button $caption $x $y $w 37
 $b.Tag=$fn
 $b.Add_Click({
  $form.UseWaitCursor=$true
  try{$status.Text=''; & $this.Tag;if(!$status.Text){$status.Text='Готово'}}
  catch{$status.Text=$_.Exception.Message;[void][Windows.Forms.MessageBox]::Show($form,$status.Text,'MailProxy','OK','Error')}
  finally{$form.UseWaitCursor=$false}
 })
}
function Refresh-Certs{
 $script:certs=@(Get-ChildItem Cert:\LocalMachine\My|Where-Object {$_.HasPrivateKey -and $_.DnsNameList}|Sort-Object NotAfter -Descending)
 $cfg=Get-Gateway
 $current=[Security.Cryptography.X509Certificates.X509Certificate2]::new("$root\rules\server.cer")
 $smtpInfo.Text="SMTP • $($cfg.host)    $($current.Subject)    до $($current.NotAfter.ToString('dd.MM.yyyy'))`r`n$($current.Thumbprint)"
 foreach($box in $smtpCert,$webCert){
  $box.Items.Clear()
  foreach($cert in $certs){
   [void]$box.Items.Add("$($cert.Subject)   •   $($cert.NotAfter.ToString('dd.MM.yyyy'))   •   $($cert.Thumbprint)")
  }
 }
 $smtpCert.SelectedIndex=[Array]::IndexOf([object[]]@($certs.Thumbprint),$current.Thumbprint)
 $address.Items.Clear()
 foreach($ip in (Get-NetIPAddress -AddressFamily IPv4 -AddressState Preferred).IPAddress){[void]$address.Items.Add($ip)}
 if(Get-Service MailProxyWeb -ErrorAction Ignore){
  $script:web=Read-Web
  $webName.Text=$web.Dns;$address.SelectedItem=$web.Endpoint.Split(':')[0];$port.SelectedItem=$web.Port
  $webCert.SelectedIndex=[Array]::IndexOf([object[]]@($certs.Thumbprint),$web.Hash)
  $webInfo.Text="HTTPS • $($web.Url)    $($web.Endpoint)`r`n$($web.Hash)"
 }else{$webName.Text=$cfg.host;$port.SelectedIndex=0;$webInfo.Text='Портал ещё не установлен'}
}
$form=[Windows.Forms.Form]::new()
$form.Font=[Drawing.Font]::new('Segoe UI',10)
$form.Text="MailProxy   •   $env:COMPUTERNAME   /   $([Security.Principal.WindowsIdentity]::GetCurrent().Name)"
$form.ClientSize=[Drawing.Size]::new(884,620)
$form.StartPosition='CenterScreen';$form.FormBorderStyle='FixedDialog';$form.MaximizeBox=$false
$tabs=Control $form TabControl '' 14 12 856 547
$secure=Control $tabs TabPage '   Сертификаты и привязка HTTPS   ' 0 0 840
$dns=Control $tabs TabPage '   Записи DNS   ' 0 0 840
$status=Control $form Label '' 20 568 835 47
$webInfo=Control $secure Label '' 22 17 804 48
$webName=Field $secure 'Имя портала' 22 74 365
$address=Field $secure 'Локальный IPv4' 403 74 254 ComboBox
$port=Field $secure 'Порт' 674 74 143 ComboBox
$port.Items.AddRange(@('8443','8444'))
$webCert=Field $secure 'Сертификат HTTPS • локальный компьютер / Личное' 22 141 795 ComboBox
Button $secure 'Применить HTTPS' 605 209 212 {Apply-Web;Refresh-Certs}
Button $secure 'Управление сертификатами…' 22 209 265 {Start-Process "$env:windir\System32\mmc.exe" -ArgumentList "$env:windir\System32\certlm.msc"}
Button $secure 'Обновить список' 300 209 185 {Refresh-Certs}
$smtpInfo=Control $secure Label '' 22 277 805 51
$smtpCert=Field $secure 'Сертификат SMTP • требуется экспортируемый закрытый ключ' 22 340 795 ComboBox
Button $secure 'Применить SMTP' 605 410 212 {Apply-Smtp;Refresh-Certs}
[void](Control $secure Label 'Для импорта PFX откройте «Управление сертификатами» → Личное → Сертификаты → Все задачи → Импорт. Для SMTP разрешите экспорт ключа.' 22 411 560 88)
$server=Field $dns 'Сервер Windows DNS (FQDN)' 16 12 278
$zone=Field $dns 'Зона' 308 12 302
Button $dns 'Загрузить зону' 627 30 202 {Refresh-Dns}
$other=Control $dns CheckBox 'Другая учётная запись для DNS' 16 73 329
Label $dns 'Изменения затронут только выбранную зону Windows DNS.' 347 76 490
$list=Control $dns ListView '' 16 110 813 200
$list.View='Details';$list.FullRowSelect=$true;$list.MultiSelect=$false;$list.HideSelection=$false
foreach($col in @(@('Имя',168),@('Тип',76),@('Значение',368),@('Приоритет',100),@('TTL',75))){[void]$list.Columns.Add($col[0],$col[1])}
$owner=Field $dns 'Имя или @' 16 320 198
$kind=Field $dns 'Тип' 227 320 140 ComboBox
$kind.Items.AddRange(@('A','AAAA','MX','CNAME','TXT'));$kind.SelectedIndex=0
$priority=Field $dns 'Приоритет MX' 381 320 193 NumericUpDown
$priority.Maximum=65535;$priority.Value=10
$ttl=Field $dns 'TTL, секунд' 589 320 240 NumericUpDown
$ttl.Maximum=2147483647;$ttl.Value=3600
$value=Field $dns 'Значение' 16 380 813
$list.Add_SelectedIndexChanged({
 if($list.SelectedItems.Count -eq 1){
  $r=$list.SelectedItems[0].Tag
  $owner.Text=$r.Name;$kind.SelectedItem=$r.Type;$value.Text=$r.Value
  $priority.Value=$r.Priority;$ttl.Value=$r.TTL
 }
})
Button $dns 'Добавить' 16 456 154 {Change-Dns Add}
Button $dns 'Изменить' 182 456 159 {Change-Dns Edit}
Button $dns 'Удалить' 354 456 158 {Change-Dns Remove}
Button $dns 'Отменить последнее изменение' 526 456 303 {Change-Dns Undo}
try{$server.Text=[DirectoryServices.ActiveDirectory.Domain]::GetComputerDomain().PdcRoleOwner.Name}catch{}
$zone.Text=@((Get-Gateway).domains)[0]
try{Refresh-Certs}catch{if($Check){throw};$status.Text=$_.Exception.Message}
if($Check){
 "tabs=$($tabs.TabCount) certs=$($certs.Count) web=$($webCert.SelectedIndex) smtp=$($smtpCert.SelectedIndex) endpoint=$($address.Text):$($port.Text)"
 if($web){Test-WebTls $address.Text $port.Text $webName.Text $web.Hash;'HTTPS OK'}
 if($server.Text -and [Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne 'S-1-5-18'){Refresh-Dns;"DNS=$($list.Items.Count)"}
}else{[void]$form.ShowDialog()}
$form.Dispose()

