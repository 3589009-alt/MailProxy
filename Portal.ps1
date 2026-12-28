#Requires -RunAsAdministrator
[CmdletBinding(SupportsShouldProcess)]
param([Parameter(Mandatory)][string]$PortalHost,[Parameter(Mandatory)][ipaddress]$Address,
 [Parameter(Mandatory)][ValidatePattern('^[0-9A-Fa-f]{40}$')][string]$Thumbprint,[ValidateSet(8443,8444)][int]$Port=8443,[switch]$Preflight)
$env:PSModulePath="$env:windir\System32\WindowsPowerShell\v1.0\Modules;$env:ProgramFiles\WindowsPowerShell\Modules"
Import-Module Microsoft.PowerShell.Utility,Microsoft.PowerShell.Security
$ErrorActionPreference='Stop'
if([Uri]::CheckHostName($PortalHost) -ne 'Dns' -or $PortalHost -notmatch '^[a-zA-Z0-9.-]+$'){throw 'Invalid DNS name'}
if($Address.AddressFamily -ne 'InterNetwork' -or !(Get-NetIPAddress -IPAddress $Address.IPAddressToString)){throw 'Specify a local IPv4 address'}
if(!$Preflight){
 Set-Location C:\MailProxy
 if(!(Get-Service MailProxy) -or (Get-Service MailProxyWeb -ErrorAction Ignore)){throw 'Check installed services'}
}
$cert=Get-Item "Cert:\LocalMachine\My\$Thumbprint"
if(!$cert.HasPrivateKey -or $cert.NotAfter -le (Get-Date) -or $cert.NotBefore -gt (Get-Date) -or $cert.DnsNameList.Unicode -notcontains $PortalHost){throw 'Expected a current certificate with matching DNS name'}
$url="https://$($PortalHost):$Port/"
$ipport="$($Address.IPAddressToString):$Port"
netsh.exe http show sslcert "ipport=$ipport" |Out-Null
if(!$LASTEXITCODE){throw 'SSL binding in use'}
$reservation=netsh.exe http show urlacl "url=$url"|Out-String
if($reservation -match [regex]::Escape($url)){throw 'URL reserved'}
if($Preflight){return}
if(!$PSCmdlet.ShouldProcess($url,'Install MailProxyWeb and shortcuts')){return}
function Check-Exit {if($LASTEXITCODE){throw "Native command failed ($LASTEXITCODE)"}}
 sc.exe create MailProxyWeb binPath= C:\MailProxy\portal.exe start= delayed-auto obj= "NT SERVICE\MailProxyWeb" DisplayName= "MailProxy Web (Rust)";Check-Exit
New-Item web.created -ItemType File|Out-Null
 sc.exe sidtype MailProxyWeb unrestricted;Check-Exit
 sc.exe failure MailProxyWeb reset= 86400 actions= restart/10000/restart/30000/restart/60000;Check-Exit
$PortalHost|Set-Content web.host -Encoding ascii
$Port|Set-Content web.port -Encoding ascii
New-Item web-log,commands -ItemType Directory -Force|Out-Null
icacls . /grant 'NT SERVICE\MailProxyWeb:(RX)';Check-Exit
foreach($p in 'portal.exe','web.port','web.host','admin.sid','domain.sid','config.json'){icacls $p /grant 'NT SERVICE\MailProxyWeb:RX';Check-Exit}
icacls reports /grant 'NT SERVICE\MailProxyWeb:(OI)(CI)RX';Check-Exit
foreach($p in 'commands','web-log','settings'){icacls $p /grant 'NT SERVICE\MailProxyWeb:(OI)(CI)M';Check-Exit}

netsh.exe http add sslcert "ipport=$ipport" "certhash=$Thumbprint" 'appid={30a22b6e-0692-4863-91c3-66fa9b304b8e}' certstorename=MY
Check-Exit
[IO.File]::WriteAllText('C:\MailProxy\binding.created',$ipport)
netsh.exe http add urlacl "url=$url" 'user=NT SERVICE\MailProxyWeb'
Check-Exit
[IO.File]::WriteAllText('C:\MailProxy\url.created',$url)
Start-Service MailProxyWeb
Start-Sleep -Seconds 3
if((Get-Service MailProxyWeb).Status -ne 'Running'){throw 'Check web-log'}
.\Shortcuts.ps1 -PortalHost $PortalHost -Port $Port



& C:\MailProxy\SetupServer.ps1
