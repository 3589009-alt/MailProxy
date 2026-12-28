#Requires -RunAsAdministrator
$env:PSModulePath="$env:windir\System32\WindowsPowerShell\v1.0\Modules;$env:ProgramFiles\WindowsPowerShell\Modules"
Import-Module Microsoft.PowerShell.Utility,Microsoft.PowerShell.Security
$ErrorActionPreference='Stop'
$root='C:\MailProxy'
if(!(Test-Path "$PSScriptRoot\setup.id") -or !(Test-Path "$root\setup.id")){return}
if((Get-Item $root).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Unexpected link'}
if((Get-Content "$PSScriptRoot\setup.id" -Raw) -ne (Get-Content "$root\setup.id" -Raw)){throw 'Installation ID mismatch'}
Set-Location $root
if(Test-Path server.created){
 $task=Get-ScheduledTask -TaskName MailProxy-Server -TaskPath '\' -ErrorAction Ignore
 if($task -and $task.Actions.Arguments -like '*C:\MailProxy\Server.ps1'){
  Stop-ScheduledTask -InputObject $task
  Unregister-ScheduledTask -InputObject $task -Confirm:$false
 }
}
if(Test-Path refresh.created){
 $task=Get-ScheduledTask -TaskName MailProxy-Refresh -TaskPath '\' -ErrorAction Ignore
 if($task -and $task.Actions.Arguments -like '*C:\MailProxy\Update.ps1'){
  Stop-ScheduledTask -InputObject $task
  Unregister-ScheduledTask -InputObject $task -Confirm:$false
 }
}
foreach($entry in @(@('web.created','MailProxyWeb','C:\MailProxy\portal.exe'),@('smtp.created','MailProxy','C:\MailProxy\mailproxy.exe service'))){
 if(!(Test-Path $entry[0])){continue}
 $name=$entry[1]
 $svc=Get-CimInstance Win32_Service -Filter "Name='$name'"
 if(!$svc){continue}
 if($svc.PathName -ne $entry[2]){throw 'Service ownership mismatch'}
 Stop-Service -Name $name
 if($name -eq 'MailProxyWeb'){continue}
 sc.exe delete $name
 if($LASTEXITCODE){throw "Cannot delete $name"}
}
if(Test-Path url.created){
 $url=(Get-Content url.created -Raw).Trim()
 if($url -match '^https://[a-z0-9.-]+:844[34]/$' -and ((netsh.exe http show urlacl "url=$url"|Out-String) -match 'MailProxyWeb')){
  netsh.exe http delete urlacl "url=$url"
 }
}
if(Test-Path panel.created){
 $base=Join-Path ([Environment]::GetFolderPath('ProgramFiles')) MailProxy
 $menu=Join-Path ([Environment]::GetFolderPath('CommonPrograms')) MailProxy
 foreach($file in 'MailProxy — Сертификаты, HTTPS и DNS.lnk','Настройки MailProxy.lnk','MailProxy — Моя почта.lnk','Управление службами MailProxy.lnk'){
  $path=Join-Path $menu $file
  if(Test-Path -LiteralPath $path){Remove-Item -LiteralPath $path}
 }
 foreach($exe in 'MailProxy-Panel.exe','MailProxy-Services.exe','MailProxy-Mail.exe'){
  $path=Join-Path $base $exe
  if((Test-Path -LiteralPath $path) -and (Get-FileHash $path).Hash -eq (Get-FileHash "$PSScriptRoot\panel.exe").Hash){Remove-Item -LiteralPath $path}
 }
 foreach($p in 'portal.host','portal.port'){Remove-Item -LiteralPath (Join-Path $base $p) -ErrorAction SilentlyContinue}
 if((Test-Path $base) -and !(Get-ChildItem -LiteralPath $base -Force)){[IO.Directory]::Delete($base)}
}
if(Test-Path binding.created){
 $ipport=(Get-Content binding.created -Raw).Trim()
 if($ipport -match '^[0-9.]+:844[34]$' -and ((netsh.exe http show sslcert "ipport=$ipport"|Out-String) -match '30a22b6e-0692-4863-91c3-66fa9b304b8e')){
  netsh.exe http delete sslcert "ipport=$ipport"
 }
}
if((Test-Path web.created) -and (Get-Service MailProxyWeb -ErrorAction Ignore)){
 sc.exe delete MailProxyWeb
 if($LASTEXITCODE){throw 'Cannot delete MailProxyWeb'}
}
if(Test-Path staging.thumb){
 $thumb=(Get-Content staging.thumb -Raw).Trim()
 if($thumb -match '^[0-9A-F]{40}$'){
  $cert=Get-Item "Cert:\LocalMachine\My\$thumb" -ErrorAction Ignore
  if($cert -and $cert.FriendlyName -eq 'MailProxy SMTP staging'){Remove-Item -LiteralPath $cert.PSPath -DeleteKey}
 }
}
foreach($file in 'mailproxy.exe','portal.exe','Update.ps1','Portal.ps1','Shortcuts.ps1','Server.ps1','SetupServer.ps1'){
 if((Test-Path -LiteralPath $file) -and (Get-FileHash $file).Hash -eq (Get-FileHash "$PSScriptRoot\$file").Hash){Remove-Item -LiteralPath $file}
}
Remove-Item -LiteralPath "$PSScriptRoot\setup.id"

