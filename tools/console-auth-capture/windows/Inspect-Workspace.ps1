param([string]$InspectPath)
$ErrorActionPreference='Stop'
function Assert-PrivateEntry([string]$LiteralPath,[string[]]$AllowedSids){
 $item=Get-Item -LiteralPath $LiteralPath -Force
 if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'CAPTURE_STORAGE_LINK'}
 $a=Get-Acl -LiteralPath $LiteralPath
 if($a.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $AllowedSids){throw 'CAPTURE_STORAGE_ACL'}
 $rules=@($a.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
 if($rules.Count -ne 3 -or @($rules|ForEach-Object{$_.IdentityReference.Value}|Sort-Object -Unique).Count -ne 3){throw 'CAPTURE_STORAGE_ACL'}
 foreach($r in $rules){
  if($r.IdentityReference.Value -notin $AllowedSids -or $r.AccessControlType -ne 'Allow' -or $r.FileSystemRights -ne [Security.AccessControl.FileSystemRights]::FullControl -or $r.PropagationFlags -ne [Security.AccessControl.PropagationFlags]::None){throw 'CAPTURE_STORAGE_ACL'}
 }
}
function Assert-PrivateRoot([string]$LiteralPath,[string]$CurrentSid,[string[]]$AllowedSids){
 $a=Get-Acl -LiteralPath $LiteralPath
 if(-not $a.AreAccessRulesProtected -or $a.GetOwner([Security.Principal.SecurityIdentifier]).Value -cne $CurrentSid){throw 'CAPTURE_STORAGE_ACL'}
 Assert-PrivateEntry $LiteralPath $AllowedSids
}
function Assert-PrivateTree([string]$LiteralPath,[string[]]$AllowedSids){
 Assert-PrivateEntry $LiteralPath $AllowedSids
 $item=Get-Item -LiteralPath $LiteralPath -Force
 if($item.PSIsContainer){
  # Inspect each child before descending. Get-ChildItem -Recurse could traverse reparse points.
  foreach($child in @(Get-ChildItem -LiteralPath $LiteralPath -Force)){
   Assert-PrivateTree $child.FullName $AllowedSids
  }
 }
}
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
try {
 $who=[Security.Principal.WindowsIdentity]::GetCurrent()
 $principal=[Security.Principal.WindowsPrincipal]::new($who)
 if(-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'CAPTURE_STORAGE_ADMIN_REQUIRED'}
 $local=[Environment]::GetFolderPath([Environment+SpecialFolder]::LocalApplicationData)
 $root=[IO.Path]::GetFullPath((Join-Path $local 'SobaeWorks\ConsoleAuthBackupWork'))
 $systemDrive=[IO.Path]::GetPathRoot($env:SystemRoot).TrimEnd('\')
 if($systemDrive -cne 'C:'){throw 'CAPTURE_STORAGE_VOLUME_UNSUPPORTED'}
 if([IO.Path]::GetPathRoot($root).TrimEnd('\') -ine $systemDrive){throw 'CAPTURE_STORAGE_VOLUME_UNSUPPORTED'}
 $volume=Get-BitLockerVolume -MountPoint 'C:' -ErrorAction Stop
 if($volume.EncryptionPercentage -ne 100 -or [string]$volume.ProtectionStatus -cne 'On' -or [string]$volume.VolumeStatus -cne 'FullyEncrypted'){throw 'CAPTURE_STORAGE_NOT_PROTECTED'}
 $disk=Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='C:'"
 if($disk.FreeSpace -lt 1073741824){throw 'CAPTURE_STORAGE_CAPACITY'}
 $expected=@($who.User.Value,'S-1-5-18','S-1-5-32-544')
 $path=if($InspectPath){[IO.Path]::GetFullPath($InspectPath)}else{$root}
 if($path -ine $root -and -not $path.StartsWith($root+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'CAPTURE_STORAGE_PATH_INVALID'}
 foreach($target in @($root,$path)){
  $cursor=$target
  while($cursor){
   $item=Get-Item -LiteralPath $cursor -Force
   if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'CAPTURE_STORAGE_LINK'}
   $p=[IO.Directory]::GetParent($cursor);if($null -eq $p){break};$cursor=$p.FullName
  }
  if(-not (Get-Item -LiteralPath $target).PSIsContainer){throw 'CAPTURE_STORAGE_PATH_INVALID'}
  if($target -ieq $root){Assert-PrivateRoot $target $who.User.Value $expected}
  else{Assert-PrivateEntry $target $expected}
 }
 if($path -ine $root){Assert-PrivateTree $path $expected}
 [Console]::WriteLine((@{ok=$true;root=$root;checked_path=$path;volume_serial=$disk.VolumeSerialNumber;free_bytes=$disk.FreeSpace;protection='On';encrypted_percentage=100;acl_verified=$true;observed_at=(Get-Date).ToUniversalTime().ToString('o')}|ConvertTo-Json -Compress))
}catch{
 $code=[string]$_.Exception.Message
 if($code -notmatch '^CAPTURE_[A-Z_]+$'){$code='CAPTURE_STORAGE_UNAVAILABLE'}
 [Console]::WriteLine((@{ok=$false;code=$code}|ConvertTo-Json -Compress))
}
