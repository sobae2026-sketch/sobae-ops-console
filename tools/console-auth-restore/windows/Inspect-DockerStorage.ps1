param([Parameter(Mandatory=$true)][string]$DockerDiskImage,[switch]$DefaultDockerDataPathConfirmed)
$ErrorActionPreference='Stop'
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
try{
 $who=[Security.Principal.WindowsIdentity]::GetCurrent()
 if(-not ([Security.Principal.WindowsPrincipal]::new($who)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'RESTORE_STORAGE_ADMIN_REQUIRED'}
 if(-not $DefaultDockerDataPathConfirmed){throw 'RESTORE_DOCKER_PATH_CONFIRMATION_REQUIRED'}
 $expected=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'Docker\wsl\disk\docker_data.vhdx'
 if([IO.Path]::GetFullPath($DockerDiskImage) -cne [IO.Path]::GetFullPath($expected)){throw 'RESTORE_DOCKER_STORAGE_UNSUPPORTED'}
 $volume=Get-BitLockerVolume -MountPoint 'C:' -ErrorAction Stop
 if($volume.EncryptionPercentage -ne 100 -or [string]$volume.ProtectionStatus -cne 'On'){throw 'RESTORE_DOCKER_STORAGE_UNPROTECTED'}
 $cursor=[IO.Path]::GetFullPath($DockerDiskImage)
 while($cursor){
  $item=Get-Item -LiteralPath $cursor -Force
  if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'RESTORE_DOCKER_STORAGE_LINK'}
  $parent=[IO.Path]::GetDirectoryName($cursor)
  if($parent -eq $cursor){break}
  $cursor=$parent
 }
 $acl=Get-Acl -LiteralPath $DockerDiskImage
 if($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -cne $who.User.Value){throw 'RESTORE_DOCKER_STORAGE_OWNER'}
 $allowed=@($who.User.Value,'S-1-5-18','S-1-5-32-544')
 # VM/capability SID ownership is not proven; do not trust a SID prefix.
 foreach($r in @($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))){
  if($r.AccessControlType -ne 'Allow' -or $r.IdentityReference.Value -notin $allowed){throw 'RESTORE_DOCKER_STORAGE_ACL'}
 }
 $wsl=Join-Path ([Environment]::GetFolderPath('UserProfile')) '.wslconfig'
 if(Test-Path -LiteralPath $wsl){
  $lines=@(Get-Content -LiteralPath $wsl|Where-Object{$_ -match '^\s*swapFile\s*='})
  if($lines.Count -gt 1){throw 'RESTORE_SWAP_LOCATION_UNSUPPORTED'}
  if($lines.Count -eq 1){
   $swap=($lines[0] -split '=',2)[1].Trim().Trim('"').Replace('\\','\')
   if([IO.Path]::GetPathRoot([IO.Path]::GetFullPath($swap)) -ine 'C:\'){throw 'RESTORE_SWAP_LOCATION_UNPROTECTED'}
  }
 }
 if([IO.Path]::GetPathRoot([IO.Path]::GetFullPath([IO.Path]::GetTempPath())) -ine 'C:\'){throw 'RESTORE_SWAP_LOCATION_UNPROTECTED'}
 foreach($page in @(Get-CimInstance Win32_PageFileUsage -ErrorAction Stop)){if([IO.Path]::GetPathRoot($page.Name) -ine 'C:\'){throw 'RESTORE_SWAP_LOCATION_UNPROTECTED'}}
 $settingsPath=Join-Path ([Environment]::GetFolderPath('ApplicationData')) 'Docker\settings-store.json'
 $settings=Get-Content -LiteralPath $settingsPath -Raw|ConvertFrom-Json
 foreach($key in @('DataFolder','dataFolder','DiskImageLocation','diskImageLocation')){
  if($settings.PSObject.Properties.Name -ccontains $key -and $settings.$key){throw 'RESTORE_CUSTOM_DOCKER_STORAGE_UNSUPPORTED'}
 }
 [pscustomobject]@{version=1;ok=$true;observed_at=[DateTime]::UtcNow.ToString('o');user_sid=$who.User.Value;docker_disk_image=$expected;disk_file_exists=$true;
  protection='On';encrypted_percentage=100;acl_verified=$true;swap_checked=$true;default_docker_data_path_confirmed_by_operator=$true;
  active_disk_binding_automatically_verified=$false;production_db_connected=$false;production_db_writes=$false}|ConvertTo-Json -Compress
}catch{
 $code=[string]$_.Exception.Message
 if($code -notmatch '^RESTORE_[A-Z_]+$'){$code='RESTORE_DOCKER_STORAGE_UNAVAILABLE'}
 [Console]::WriteLine((@{ok=$false;code=$code;production_db_connected=$false;production_db_writes=$false}|ConvertTo-Json -Compress))
 exit 1
}
