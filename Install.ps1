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
function Initialize-MailProxyRole {
 $name='MailProxy Administrators'
 $machine=Get-CimInstance Win32_ComputerSystem
 $identity=[Security.Principal.WindowsIdentity]::GetCurrent()
 $principal=[Security.Principal.WindowsPrincipal]::new($identity)
 $domainAdmin=$false
 if($machine.PartOfDomain -and !$identity.IsSystem -and $identity.Name.Split('\')[0] -ne $env:COMPUTERNAME){
  $domain=[DirectoryServices.ActiveDirectory.Domain]::GetComputerDomain()
  $entry=$domain.GetDirectoryEntry()
  $domainSid=[Security.Principal.SecurityIdentifier]::new([byte[]]$entry.Properties['objectSid'][0],0)
  $domainAdmin=$principal.IsInRole([Security.Principal.SecurityIdentifier]::new($domainSid.Value+'-512'))
 }
 if($domainAdmin){
  $search=[DirectoryServices.DirectorySearcher]::new($entry)
  $search.Filter="(sAMAccountName=$name)"
  $found=$search.FindOne()
  if($found){
   $group=$found.GetDirectoryEntry()
   if($group.SchemaClassName -ne 'group' -or [int]$group.Properties['groupType'][0] -ge 0 -or $group.Properties['cn'][0] -ne $name){throw 'Conflicting AD object'}
  }else{
   $container=[ADSI]("LDAP://<WKGUID=a9d1ca15768811d1aded00c04fd8d5cd,"+$entry.Properties['distinguishedName'][0]+">")
   $group=$container.Children.Add("CN=$name",'group')
   $group.Put('sAMAccountName',$name)
   $group.Put('groupType',-2147483646)
   $group.Put('description','MailProxy portal administrators')
   $group.CommitChanges()
  }
  $group.RefreshCache(@('objectSid'))
  $id=[Security.Principal.SecurityIdentifier]::new([byte[]]$group.Properties['objectSid'][0],0)
  if($id.AccountDomainSid.Value -ne $domainSid.Value){throw 'Group domain mismatch'}
  return 'domain:'+$id.Value
 }
 if($machine.DomainRole -ge 4){throw 'A domain controller has no local groups. Run as a domain administrator.'}
 $group=Get-LocalGroup -Name $name -ErrorAction SilentlyContinue
 if(!$group){$group=New-LocalGroup -Name $name -Description 'MailProxy portal administrators'}
 return $group.SID.Value
}
$dest='C:\MailProxy'
if((Test-Path $dest) -or (Get-Service MailProxy,MailProxyWeb -ErrorAction Ignore) -or (Get-ScheduledTask -TaskName MailProxy-Refresh -ErrorAction Ignore)){throw 'Existing installation detected'}
if(([ipaddress]$Relay).AddressFamily -ne 'InterNetwork' -or ([ipaddress]$Relay).IPAddressToString -ne $Relay){throw 'Invalid relay IPv4'}
$localPort=0
$used=@(Get-NetTCPConnection|ForEach-Object LocalPort)
foreach($candidate in 2525..2545){
 if($candidate -in $used){continue}
 $probe=[Net.Sockets.TcpListener]::new([ipaddress]::Loopback,$candidate)
 try{$probe.ExclusiveAddressUse=$true;$probe.Start();$localPort=$candidate;break}catch{continue}finally{$probe.Stop()}
}
if(!$localPort){throw 'No available local staging port in 2525-2545'}
if($PortalHost){& "$PSScriptRoot\Portal.ps1" -PortalHost $PortalHost -Address $Address -Thumbprint $Thumbprint -Port $Port -Preflight}
if(Test-Path (Join-Path ([Environment]::GetFolderPath('ProgramFiles')) MailProxy)){throw 'Existing panel folder'}
$srcPanel=Join-Path $PSScriptRoot panel.exe
if(!(Test-Path $srcPanel -PathType Leaf)){throw 'Missing panel.exe'}
$files='mailproxy.exe','portal.exe','Update.ps1','Portal.ps1','Shortcuts.ps1','Server.ps1','SetupServer.ps1','README.md'
foreach($file in $files){if(!(Test-Path "$PSScriptRoot\$file" -PathType Leaf)){throw "Missing $file"}}
$c=Get-Content "$PSScriptRoot\config.json" -Raw -Encoding UTF8|ConvertFrom-Json
$c.domains=@($Domain.ToLowerInvariant())
$c.host=$Gateway
$c.relay=$Relay
$c.relay_name=$RelayName
$c.port=$RelayPort
$c.threshold=$Threshold
$c.stage=$true
$c.listen="127.0.0.1:$localPort"
if(!$PSCmdlet.ShouldProcess($dest,'Install MailProxy in staging mode')){return}
$roleSid=Initialize-MailProxyRole
if($roleSid -notmatch '^(domain:)?S-1-5-21-\d+-\d+-\d+-\d+\z'){throw 'Invalid role SID'}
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
$domainAdmins=''
if((Get-CimInstance Win32_ComputerSystem).PartOfDomain){
 $domainEntry=[DirectoryServices.ActiveDirectory.Domain]::GetComputerDomain().GetDirectoryEntry()
 $domainAdmins=[Security.Principal.SecurityIdentifier]::new([byte[]]$domainEntry.Properties['objectSid'][0],0).Value+'-512'
}
[IO.File]::WriteAllText("$dest\domain.sid",$domainAdmins)
foreach($file in $files){Copy-Item "$PSScriptRoot\$file" $dest}
[IO.File]::WriteAllText("$dest\admin.sid",$roleSid)
[IO.File]::WriteAllText("$dest\config.json",($c|ConvertTo-Json -Depth 6))
New-Item settings,rules,data,data\jobs,data\scan,reports,commands,web-log -ItemType Directory|Out-Null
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
Get-NetTCPConnection -LocalPort $localPort -LocalAddress 127.0.0.1 -State Listen
$base=Join-Path ([Environment]::GetFolderPath('ProgramFiles')) MailProxy
if(Test-Path $base){throw 'Panel already installed'}
New-Item -Path $base -ItemType Directory|Out-Null
foreach($exe in 'MailProxy-Panel.exe','MailProxy-Services.exe','MailProxy-Mail.exe'){Copy-Item -LiteralPath $srcPanel -Destination (Join-Path $base $exe)}
New-Item panel.created -ItemType File|Out-Null
& "$dest\Shortcuts.ps1"
if($PortalHost){& "$dest\Portal.ps1" -PortalHost $PortalHost -Address $Address -Thumbprint $Thumbprint -Port $Port}
Write-Output 'Staging only. Check rules\updates.log and run mailproxy.exe status before changing config.json.'
