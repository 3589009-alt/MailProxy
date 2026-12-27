#Requires -RunAsAdministrator
[CmdletBinding(SupportsShouldProcess)]
param([Parameter(Mandatory)][string]$Domain,[Parameter(Mandatory)][string]$Gateway)
$ErrorActionPreference='Stop'
foreach($name in $Domain,$Gateway){
 if([Uri]::CheckHostName($name) -ne 'Dns' -or $name -notmatch '^[a-zA-Z0-9.-]+$'){throw "Invalid DNS name $name"}
}
$dest='C:\MailProxy'
if((Test-Path $dest) -or (Get-Service MailProxy,MailProxyWeb -ErrorAction Ignore) -or (Get-ScheduledTask -TaskName MailProxy-Refresh -ErrorAction Ignore)){throw 'Existing installation detected'}
$files='mailproxy.exe','portal.exe','Update.ps1','Portal.ps1','Shortcuts.ps1','README.md'
foreach($file in $files){if(!(Test-Path "$PSScriptRoot\$file" -PathType Leaf)){throw "Missing $file"}}
$c=Get-Content "$PSScriptRoot\config.json" -Raw -Encoding UTF8|ConvertFrom-Json
$c.domains=@($Domain.ToLowerInvariant())
$c.host=$Gateway
$c.stage=$true
$c.listen='127.0.0.1:2525'
if(!$PSCmdlet.ShouldProcess($dest,'Install MailProxy in staging mode')){return}
function Check-Exit {if($LASTEXITCODE){throw "Native command failed ($LASTEXITCODE)"}}
New-Item $dest -ItemType Directory|Out-Null
Set-Location $dest
icacls.exe . /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'
Check-Exit
foreach($file in $files){Copy-Item "$PSScriptRoot\$file" $dest}
[IO.File]::WriteAllText("$dest\config.json",($c|ConvertTo-Json -Depth 6))
New-Item rules,data,data\jobs,data\scan,reports,commands,web-log -ItemType Directory|Out-Null
$cert=New-SelfSignedCertificate -DnsName $Gateway,localhost -FriendlyName 'MailProxy SMTP staging' -CertStoreLocation Cert:\LocalMachine\My -KeyExportPolicy Exportable -NotAfter (Get-Date).AddYears(1)
$pw=[guid]::NewGuid().ToString('N')+[guid]::NewGuid().ToString('N')
Export-PfxCertificate -Cert $cert -FilePath "$dest\rules\server.pfx" -Password (ConvertTo-SecureString $pw -AsPlainText -Force)|Out-Null
Export-Certificate -Cert $cert -FilePath "$dest\rules\server.cer"|Out-Null
[IO.File]::WriteAllText("$dest\rules\password",$pw)
sc.exe create MailProxy binPath= "C:\MailProxy\mailproxy.exe service" start= delayed-auto obj= "NT SERVICE\MailProxy"
Check-Exit
sc.exe sidtype MailProxy unrestricted
Check-Exit
icacls.exe . /grant 'NT SERVICE\MailProxy:(OI)(CI)RX'
Check-Exit
foreach($folder in 'data','reports','commands'){
 icacls.exe $folder /grant 'NT SERVICE\MailProxy:(OI)(CI)M'
 Check-Exit
}
$action=New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument '-NoProfile -NonInteractive -File C:\MailProxy\Update.ps1'
$trigger=New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(15) -RepetitionInterval (New-TimeSpan -Minutes 15)
Register-ScheduledTask -TaskName MailProxy-Refresh -Action $action -Trigger $trigger -User SYSTEM -RunLevel Highest|Out-Null
Start-ScheduledTask MailProxy-Refresh
Start-Service MailProxy
Start-Sleep -Seconds 3
if((Get-Service MailProxy).Status -ne 'Running'){throw 'Check C:\MailProxy\data'}
Get-NetTCPConnection -LocalPort 2525 -LocalAddress 127.0.0.1 -State Listen
Write-Output 'Staging only. Check rules\updates.log and run mailproxy.exe status before changing config.json.'
