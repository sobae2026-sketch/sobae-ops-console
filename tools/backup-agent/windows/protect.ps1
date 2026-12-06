param([ValidateSet('Protect','Unprotect')][string]$Mode)
$ErrorActionPreference='Stop'
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
try{
 Add-Type -AssemblyName System.Security
 $inputValue=[Console]::In.ReadToEnd().Trim()
 if($inputValue.Length-gt 8192){throw 'DEVICE_SECRET_INVALID'}
 $bytes=[Convert]::FromBase64String($inputValue)
 $entropy=[Text.Encoding]::UTF8.GetBytes('Sobae.BackupAgent.v1')
 if($Mode-eq 'Protect'){
  if([Text.Encoding]::UTF8.GetString($bytes)-cnotmatch '^[0-9a-f]{64}$'){throw 'DEVICE_SECRET_INVALID'}
  $result=[Security.Cryptography.ProtectedData]::Protect($bytes,$entropy,[Security.Cryptography.DataProtectionScope]::CurrentUser)
 }else{
  $result=[Security.Cryptography.ProtectedData]::Unprotect($bytes,$entropy,[Security.Cryptography.DataProtectionScope]::CurrentUser)
  if([Text.Encoding]::UTF8.GetString($result)-cnotmatch '^[0-9a-f]{64}$'){throw 'DEVICE_SECRET_INVALID'}
 }
 [Console]::WriteLine([Convert]::ToBase64String($result))
}catch{[Console]::WriteLine('DEVICE_SECRET_REJECTED');exit 1}
