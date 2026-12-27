#Requires -RunAsAdministrator
param([string]$Domain,[string]$Gateway,[string]$Relay,[string]$RelayName,[string]$RelayPort,[string]$Threshold,
 [string]$PortalHost,[string]$Address,[string]$Thumbprint,[string]$Port)
$env:PSModulePath="$env:windir\System32\WindowsPowerShell\v1.0\Modules;$env:ProgramFiles\WindowsPowerShell\Modules"
Import-Module Microsoft.PowerShell.Utility,Microsoft.PowerShell.Security
$ErrorActionPreference='Stop'
try {
 & "$PSScriptRoot\Install.ps1" @PSBoundParameters
}catch{
 $msg=$_.Exception.Message
 if(Test-Path "$PSScriptRoot\setup.id"){
  try{& "$PSScriptRoot\Remove.ps1"}catch{$msg+=" / Cleanup: $($_.Exception.Message)"}
 }
 [IO.File]::WriteAllText("$PSScriptRoot\error.txt",$msg,[Text.Encoding]::UTF8)
 exit 1
}
