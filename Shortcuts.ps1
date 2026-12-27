param([Parameter(Mandatory)][string]$PortalHost,[ValidateSet(8443,8444)][int]$Port=8443)
$ErrorActionPreference='Stop'
if([Uri]::CheckHostName($PortalHost) -ne 'Dns'){throw 'Invalid portal DNS name'}
$d=Join-Path ([Environment]::GetFolderPath('CommonPrograms')) MailProxy
New-Item $d -ItemType Directory -Force|Out-Null
$ws=New-Object -ComObject WScript.Shell
foreach($item in @(@('MailProxy — Моя почта','',17),@('MailProxy — Администрирование','admin',21))){
 $path=Join-Path $d ($item[0]+'.lnk')
 $url="https://$($PortalHost):$Port/"+$item[1]
 $tmp=Join-Path $d ([guid]::NewGuid().ToString()+'.lnk')
 $link=$ws.CreateShortcut($tmp)
 $link.TargetPath="$env:windir\explorer.exe"
 $link.Arguments=$url
 $link.Description=$item[0]
 $link.IconLocation="$env:windir\System32\shell32.dll,"+$item[2]
 $link.Save()
 $read=$ws.CreateShortcut($tmp)
 if($read.Arguments -ne $url -or $read.TargetPath -ne "$env:windir\explorer.exe"){throw 'Shortcut validation failed'}
 Move-Item -LiteralPath $tmp -Destination $path -Force
 "$path -> $url"
}
