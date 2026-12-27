#Requires -RunAsAdministrator
[CmdletBinding(SupportsShouldProcess)]
param([Parameter(Mandatory)][string]$Domain,[Parameter(Mandatory)][string]$Gateway,
 [string]$Relay='192.0.2.10',[string]$RelayName='mail.example.org',[ValidateRange(1,65535)][int]$RelayPort=125,
 [ValidateRange(1,100)][int]$Threshold=7,[string]$PortalHost,[string]$Address,[string]$Thumbprint,[ValidateSet(8443,8444)][int]$Port=8443)
$env:PSModulePath="$env:windir\System32\WindowsPowerShell\v1.0\Modules;$env:ProgramFiles\WindowsPowerShell\Modules"
Import-Module Microsoft.PowerShell.Utility,Microsoft.PowerShell.Security
$ErrorActionPreference='Stop'
foreach($name in $Domain,$Gateway,$RelayName){
 if([Uri]::CheckHostName($name) -ne 'Dns' -or $name -notmatch '^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$'){throw "Invalid DNS name $name"}
}
$dest='C:\MailProxy'
if((Test-Path $dest) -or (Get-Service MailProxy,MailProxyWeb -ErrorAction Ignore) -or (Get-ScheduledTask -TaskName MailProxy-Refresh -ErrorAction Ignore)){throw 'Existing installation detected'}
if(([ipaddress]$Relay).AddressFamily -ne 'InterNetwork' -or ([ipaddress]$Relay).IPAddressToString -ne $Relay){throw 'Invalid relay IPv4'}
if(Get-NetTCPConnection -LocalPort 2525 -State Listen -ErrorAction Ignore){throw 'TCP 2525 already in use'}
if($PortalHost){& "$PSScriptRoot\Portal.ps1" -PortalHost $PortalHost -Address $Address -Thumbprint $Thumbprint -Port $Port -Preflight}
$files='mailproxy.exe','portal.exe','Update.ps1','Portal.ps1','Shortcuts.ps1','README.md'
foreach($file in $files){if(!(Test-Path "$PSScriptRoot\$file" -PathType Leaf)){throw "Missing $file"}}
$c=Get-Content "$PSScriptRoot\config.json" -Raw -Encoding UTF8|ConvertFrom-Json
$c.domains=@($Domain.ToLowerInvariant())
$c.host=$Gateway
$c.relay=$Relay
$c.relay_name=$RelayName
$c.port=$RelayPort
$c.threshold=$Threshold
$c.stage=$true
$c.listen='127.0.0.1:2525'
if(!$PSCmdlet.ShouldProcess($dest,'Install MailProxy in staging mode')){return}
function Check-Exit {if($LASTEXITCODE){throw "Native command failed ($LASTEXITCODE)"}}
$acl=New-Object System.Security.AccessControl.DirectorySecurity
$acl.SetSecurityDescriptorSddlForm('D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)')
$di=New-Object System.IO.DirectoryInfo($dest)
$di.Create($acl)
[IO.File]::WriteAllText("$dest\setup.id",[guid]::NewGuid().ToString())
Copy-Item "$dest\setup.id" "$PSScriptRoot\setup.id" -Force
Set-Location $dest
icacls.exe . /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'
Check-Exit
foreach($file in $files){Copy-Item "$PSScriptRoot\$file" $dest}
[IO.File]::WriteAllText("$dest\config.json",($c|ConvertTo-Json -Depth 6))
New-Item rules,data,data\jobs,data\scan,reports,commands,web-log -ItemType Directory|Out-Null
$cert=New-SelfSignedCertificate -DnsName $Gateway,localhost -FriendlyName 'MailProxy SMTP staging' -CertStoreLocation Cert:\LocalMachine\My -KeyExportPolicy Exportable -NotAfter (Get-Date).AddYears(1)
$pw=[guid]::NewGuid().ToString('N')+[guid]::NewGuid().ToString('N')
[IO.File]::WriteAllText("$dest\staging.thumb",$cert.Thumbprint)
Export-PfxCertificate -Cert $cert -FilePath "$dest\rules\server.pfx" -Password (ConvertTo-SecureString $pw -AsPlainText -Force)|Out-Null
Export-Certificate -Cert $cert -FilePath "$dest\rules\server.cer"|Out-Null
[IO.File]::WriteAllText("$dest\rules\password",$pw)
sc.exe create MailProxy binPath= "C:\MailProxy\mailproxy.exe service" start= delayed-auto obj= "NT SERVICE\MailProxy"
Check-Exit
New-Item smtp.created -ItemType File|Out-Null
sc.exe sidtype MailProxy unrestricted
Check-Exit
icacls.exe . /grant 'NT SERVICE\MailProxy:(OI)(CI)RX'
Check-Exit
foreach($folder in 'data','reports','commands'){
 icacls.exe $folder /grant 'NT SERVICE\MailProxy:(OI)(CI)M'
 Check-Exit
}
$action=New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument '-NoProfile -NonInteractive -File C:\MailProxy\Update.ps1'
$trigger=New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(2) -RepetitionInterval (New-TimeSpan -Minutes 15)
Register-ScheduledTask -TaskName MailProxy-Refresh -Action $action -Trigger $trigger -User SYSTEM -RunLevel Highest|Out-Null

New-Item refresh.created -ItemType File|Out-Null
Start-Service MailProxy
Start-Sleep -Seconds 3
if((Get-Service MailProxy).Status -ne 'Running'){throw 'Check C:\MailProxy\data'}
Get-NetTCPConnection -LocalPort 2525 -LocalAddress 127.0.0.1 -State Listen
if($PortalHost){& "$dest\Portal.ps1" -PortalHost $PortalHost -Address $Address -Thumbprint $Thumbprint -Port $Port}
Write-Output 'Staging only. Check rules\updates.log and run mailproxy.exe status before changing config.json.'