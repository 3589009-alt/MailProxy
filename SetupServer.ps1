#Requires -RunAsAdministrator
$ErrorActionPreference='Stop'
Set-Location C:\MailProxy
if(!(Test-Path Server.ps1) -or !(Get-Service MailProxyWeb) -or (Get-ScheduledTask -TaskName MailProxy-Server -ErrorAction Ignore)){throw 'Check MailProxy-Server installation'}
foreach($folder in 'system-in','system-out'){
 if(Test-Path $folder){throw "Existing $folder"}
 $perm=if($folder -eq 'system-in'){'M'}else{'RX'}
 New-Item $folder -ItemType Directory|Out-Null
 icacls.exe $folder /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' "NT SERVICE\MailProxyWeb:(OI)(CI)$perm"|Out-Null
 if($LASTEXITCODE){throw 'ACL'}
}
$action=New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument '-NoProfile -NonInteractive -WindowStyle Hidden -File C:\MailProxy\Server.ps1'
$options=New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 20 -RestartInterval (New-TimeSpan -Minutes 1) -MultipleInstances IgnoreNew -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask -TaskName MailProxy-Server -Action $action -Settings $options -Trigger (New-ScheduledTaskTrigger -AtStartup) -User SYSTEM -RunLevel Highest|Out-Null
New-Item server.created -ItemType File|Out-Null
Start-ScheduledTask MailProxy-Server
Start-Sleep 3
if((Get-ScheduledTask MailProxy-Server).State -ne 'Running'){throw 'MailProxy-Server unavailable'}