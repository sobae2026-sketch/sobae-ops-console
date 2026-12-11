# Read only. Reports what a child Windows PowerShell of the helper can resolve, and what is already
# registered for the helper's URI. Creates, changes and connects to nothing.
$ErrorActionPreference='Stop'
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
try{
 $commands=@{}
 foreach($name in 'Get-FileHash','ConvertTo-Json','ConvertFrom-Json','Set-Acl','Get-CimInstance','Get-BitLockerVolume'){
  $commands[$name]=[bool](Get-Command -Name $name -ErrorAction SilentlyContinue)
 }
 # Run one of them for real: Get-Command alone does not prove that the module loads.
 $commands['Get-FileHash']=$commands['Get-FileHash']-and((Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash.Length-eq 64)
 $key='HKCU:\Software\Classes\sobae-backup'
 $registered=Test-Path -LiteralPath $key
 $command=$null
 if($registered-and(Test-Path -LiteralPath ($key+'\shell\open\command'))){$command=[string](Get-Item -LiteralPath ($key+'\shell\open\command')).GetValue('')}
 [Console]::WriteLine((@{version=$PSVersionTable.PSVersion.ToString();edition=[string]$PSVersionTable.PSEdition;commands=$commands;uri_registered=$registered;uri_command=$command}|ConvertTo-Json -Compress -Depth 3))
}catch{[Console]::WriteLine('PREFLIGHT_FAILED');exit 1}
