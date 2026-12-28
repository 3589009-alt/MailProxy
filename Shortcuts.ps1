param([string]$PortalHost,[ValidateSet(8443,8444)][int]$Port=8443)
$ErrorActionPreference='Stop'
$base=Join-Path ([Environment]::GetFolderPath('ProgramFiles')) MailProxy
$d=Join-Path ([Environment]::GetFolderPath('CommonPrograms')) MailProxy
New-Item $d -ItemType Directory -Force|Out-Null
if($PortalHost){
 if([Uri]::CheckHostName($PortalHost) -ne 'Dns' -or $PortalHost -notmatch '^[a-zA-Z0-9.-]+$'){throw 'Invalid portal DNS name'}
 $PortalHost|Set-Content "$base\portal.host" -Encoding ascii
 $Port|Set-Content "$base\portal.port" -Encoding ascii
}
$ws=New-Object -ComObject WScript.Shell
foreach($item in @(@('MailProxy — Сертификаты, HTTPS и DNS','--infrastructure','MailProxy-Panel.exe'),@('Настройки MailProxy','--web','MailProxy-Panel.exe'),@('MailProxy — Моя почта','--mail','MailProxy-Mail.exe'),@('Управление службами MailProxy','--service-control','MailProxy-Services.exe'))){
 $exe=Join-Path $base $item[2]
 if(!(Test-Path -LiteralPath $exe -PathType Leaf)){throw "Missing $exe"}
 $path=Join-Path $d ($item[0]+'.lnk')
 $tmp=Join-Path $d ([guid]::NewGuid().ToString()+'.lnk')
 $link=$ws.CreateShortcut($tmp)
 $link.TargetPath=$exe
 $link.Arguments=$item[1]
 $link.WorkingDirectory=$base
 $link.Description=$item[0]
 $link.IconLocation="$exe,0"
 $link.Save()
 if($item[1] -eq '--service-control'){
  $bytes=[IO.File]::ReadAllBytes($tmp)
  $bytes[21]=$bytes[21] -bor 32
  [IO.File]::WriteAllBytes($tmp,$bytes)
 }
 $read=$ws.CreateShortcut($tmp)
 if($read.Arguments -ne $item[1] -or $read.TargetPath -ne $exe){throw 'Shortcut validation failed'}
 Move-Item -LiteralPath $tmp -Destination $path -Force
 "$path -> $exe $($item[1])"
}

