Set-StrictMode -Version Latest
Add-Type -AssemblyName System.IO.Compression
$script:PackNames=@('backup.dump','source-baseline.json','BACKUP_RECORD.json','D_OBSERVATION.json','backup-procedure.md','recovery-procedure.md','backup-recovery-inventory.md','backup-operations.md','RECOVERY_README.txt')
function Assert-PackPath([string]$Path){
 $full=[IO.Path]::GetFullPath($Path);$current=$full
 while($current){
  if(Test-Path -LiteralPath $current){$item=Get-Item -LiteralPath $current -Force;if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint)-ne 0){throw 'PACK_LINK_REJECTED'}}
  $parent=[IO.Path]::GetDirectoryName($current);if($parent-eq $current){break};$current=$parent
 }
 return $full
}
function Get-PackFileHash([string]$Path){
 $p=Assert-PackPath $Path;$stream=[IO.File]::Open($p,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
 try{$hash=[Security.Cryptography.SHA256]::Create();try{return [BitConverter]::ToString($hash.ComputeHash($stream)).Replace('-','').ToLowerInvariant()}finally{$hash.Dispose()}}finally{$stream.Dispose()}
}
function Get-PackStreamHash($Stream,[long]$ExpectedBytes){
 $hash=[Security.Cryptography.SHA256]::Create();$buffer=New-Object byte[] 65536;$total=[long]0
 try{
  while(($count=$Stream.Read($buffer,0,$buffer.Length))-gt 0){
   $total+=$count;if($total-gt $ExpectedBytes){throw 'PACK_SIZE_MISMATCH'}
   [void]$hash.TransformBlock($buffer,0,$count,$buffer,0)
  }
  if($total-ne $ExpectedBytes){throw 'PACK_SIZE_MISMATCH'}
  [void]$hash.TransformFinalBlock((New-Object byte[] 0),0,0)
  return [BitConverter]::ToString($hash.Hash).Replace('-','').ToLowerInvariant()
 }finally{$hash.Dispose()}
}
function Get-PackSource([string]$RunDirectory){
 $run=Assert-PackPath $RunDirectory
 $owner=Get-Content -LiteralPath (Join-Path $run 'OWNER.json') -Raw -Encoding UTF8|ConvertFrom-Json
 $result=Get-Content -LiteralPath (Join-Path $run 'RESULT.json') -Raw -Encoding UTF8|ConvertFrom-Json
 $manifestPath=Join-Path $run 'EXPECTED_ATTACHMENTS.json'
 $manifest=Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8|ConvertFrom-Json
 if((Test-Path -LiteralPath (Join-Path $run 'FAILED.json'))-or $owner.kind-cne 'sobae-backup-ops'-or $owner.directory-ine $run -or $result.kind-cne 'SOB_AE_CAPTURE_RESULT_V2'-or $result.database_capture_verified-isnot [bool]-or $result.database_capture_verified-ne $true -or $result.recovery_verified-isnot [bool]-or $result.recovery_verified-ne $false-or $result.run_directory-ine $run -or $manifest.kind-cne 'SOB_AE_ROUTINE_ATTACHMENTS_V2'-or $manifest.reason-cne $result.reason -or [string]$manifest.change_id-cne [string]$result.change_id){throw 'PACK_SOURCE_INVALID'}
 $manifestHash=Get-PackFileHash $manifestPath
 if($result.manifest_sha256-cne $manifestHash){throw 'PACK_SOURCE_INVALID'}
 $rows=@($manifest.files)
 if($rows.Count-ne 9-or @($rows.name|Select-Object -Unique).Count-ne 9){throw 'PACK_FILE_SET_INVALID'}
 $actual=@((Get-ChildItem -LiteralPath (Join-Path $run 'database') -Force)+(Get-ChildItem -LiteralPath (Join-Path $run 'attachments') -Force))
 if($actual.Count-ne 9-or @($actual|Where-Object{$_.PSIsContainer}).Count){throw 'PACK_FILE_SET_INVALID'}
 foreach($row in $rows){
  if($row.name-cnotin $script:PackNames-or $row.sha256-cnotmatch '^[0-9a-f]{64}$' -or ($row.bytes-isnot [int]-and $row.bytes-isnot [long])-or $row.bytes-le 0){throw 'PACK_MANIFEST_INVALID'}
  $folder=if($row.name-cin @('backup.dump','source-baseline.json')){'database'}else{'attachments'}
  $path=Assert-PackPath (Join-Path (Join-Path $run $folder) $row.name)
  if($path-ine [IO.Path]::GetFullPath([string]$row.source_path)-or (Get-Item -LiteralPath $path).Length-ne $row.bytes -or (Get-PackFileHash $path)-cne $row.sha256){throw 'PACK_SOURCE_CHANGED'}
 }
 $record=Get-Content -LiteralPath (Join-Path $run 'attachments\BACKUP_RECORD.json') -Raw -Encoding UTF8|ConvertFrom-Json
 $baseline=Get-Content -LiteralPath (Join-Path $run 'database\source-baseline.json') -Raw -Encoding UTF8|ConvertFrom-Json
 if($record.database_capture_verified-isnot [bool]-or $record.database_capture_verified-ne $true -or $record.runner_commit-cnotmatch '^[0-9a-f]{40}$' -or $record.backup_sha256-cne (@($rows|Where-Object name -ceq 'backup.dump')[0].sha256) -or $record.baseline_sha256-cne (@($rows|Where-Object name -ceq 'source-baseline.json')[0].sha256) -or $baseline.backup_sha256-cne $record.backup_sha256){throw 'PACK_SOURCE_INVALID'}
 return [pscustomobject]@{run=$run;rows=$rows;manifest_sha256=$manifestHash;record=$record}
}
# I/O boundary only. Size and hash of the written temporary file are checked by the caller.
function Copy-PackEntry($Source,$Output){$Source.CopyTo($Output)}
function Test-BackupPack {
 param([string]$PackPath,[string]$ExpectedPackSha256,[string]$ExpectedManifestSha256,[string]$ExtractDirectory,[long]$MaxTotalBytes=21474836480,[switch]$ResumeExtraction)
 if($ExpectedPackSha256-cnotmatch '^[0-9a-f]{64}$'-or $ExpectedManifestSha256-cnotmatch '^[0-9a-f]{64}$'){throw 'PACK_EXPECTATION_REQUIRED'}
 $path=Assert-PackPath $PackPath
 $source=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
 try{
  $hash=[Security.Cryptography.SHA256]::Create()
  try{$actualHash=[BitConverter]::ToString($hash.ComputeHash($source)).Replace('-','').ToLowerInvariant()}finally{$hash.Dispose()}
  if($actualHash-cne $ExpectedPackSha256){throw 'PACK_HASH_MISMATCH'}
  $source.Position=0;$archive=[IO.Compression.ZipArchive]::new($source,[IO.Compression.ZipArchiveMode]::Read,$true)
  try{
   $entries=@($archive.Entries)
   if($entries.Count-ne 10-or @($entries.FullName|Select-Object -Unique).Count-ne 10){throw 'PACK_FILE_SET_INVALID'}
   foreach($entry in $entries){
    if($entry.FullName-cne 'manifest.json'-and $entry.FullName-cnotin $script:PackNames){throw 'PACK_ENTRY_REJECTED'}
    if((($entry.ExternalAttributes-shr 16)-band 61440)-eq 40960-or ($entry.ExternalAttributes-band 1024)-ne 0){throw 'PACK_LINK_REJECTED'}
    if($entry.Length-le 0-or $entry.Length-gt $MaxTotalBytes-or $entry.CompressedLength-le 0 -or ($entry.Length/[double]$entry.CompressedLength)-gt 200){throw 'PACK_LIMIT_EXCEEDED'}
   }
   $manifestEntry=$archive.GetEntry('manifest.json')
   if($null-eq $manifestEntry-or $manifestEntry.Length-gt 65536){throw 'PACK_MANIFEST_INVALID'}
   $ms=$manifestEntry.Open();$memory=[IO.MemoryStream]::new();$buffer=New-Object byte[] 4096;$manifestBytes=0
   try{
    while(($read=$ms.Read($buffer,0,$buffer.Length))-gt 0){
     $manifestBytes+=$read;if($manifestBytes-gt 65536){throw 'PACK_LIMIT_EXCEEDED'}
     $memory.Write($buffer,0,$read)
    }
    if($manifestBytes-ne $manifestEntry.Length){throw 'PACK_SIZE_MISMATCH'}
    $manifestText=[Text.UTF8Encoding]::new($false,$true).GetString($memory.ToArray())
   }finally{$memory.Dispose();$ms.Dispose()}
   $manifest=$manifestText|ConvertFrom-Json
   if($manifest.kind-cne 'SOB_AE_DB_PACK_V1'-or $manifest.source_manifest_sha256-cne $ExpectedManifestSha256){throw 'PACK_MANIFEST_INVALID'}
   $rows=@($manifest.files)
   if($rows.Count-ne 9-or @($rows.name|Select-Object -Unique).Count-ne 9){throw 'PACK_FILE_SET_INVALID'}
   $total=[long]0
   foreach($row in $rows){
    if($row.name-cnotin $script:PackNames-or $row.sha256-cnotmatch '^[0-9a-f]{64}$' -or ($row.bytes-isnot [int]-and $row.bytes-isnot [long])-or $row.bytes-le 0){throw 'PACK_MANIFEST_INVALID'}
    $entry=$archive.GetEntry($row.name)
    if($null-eq $entry-or $entry.Length-ne $row.bytes){throw 'PACK_SIZE_MISMATCH'}
    $total+=$row.bytes;if($total-gt $MaxTotalBytes){throw 'PACK_LIMIT_EXCEEDED'}
    $stream=$entry.Open();try{$entryHash=Get-PackStreamHash $stream $row.bytes}finally{$stream.Dispose()}
    if($entryHash-cne $row.sha256){throw 'PACK_CONTENT_MISMATCH'}
   }
   if($ExtractDirectory){
    $destination=Assert-PackPath $ExtractDirectory
    if(-not(Test-Path -LiteralPath $destination -PathType Container)){throw 'PACK_DESTINATION_NOT_EMPTY'}
    $present=@(Get-ChildItem -LiteralPath $destination -Force)
    if($present.Count-and -not $ResumeExtraction){throw 'PACK_DESTINATION_NOT_EMPTY'}
    foreach($item in $present){
     $row=@($rows|Where-Object name -ceq $item.Name)
     if($item.PSIsContainer-or $row.Count-ne 1-or $item.Length-ne $row[0].bytes-or (Get-PackFileHash $item.FullName)-cne $row[0].sha256){throw 'PACK_RESUME_CONTENT_MISMATCH'}
    }
    if([IO.Path]::GetDirectoryName($path)-ieq $destination){throw 'PACK_DESTINATION_REJECTED'}
    foreach($row in $rows){
     $target=Assert-PackPath (Join-Path $destination $row.name)
     if($ResumeExtraction-and (Test-Path -LiteralPath $target)){continue}
     # A file receives its final name only after its size and hash match. An interrupted write keeps the partial name.
     $partial=$target+'.sobae-partial-'+[guid]::NewGuid().ToString('N');$created=$false
     try{
      $output=[IO.File]::Open($partial,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None);$created=$true
      $stream=$null
      try{$stream=$archive.GetEntry($row.name).Open();Copy-PackEntry $stream $output;$output.Flush($true)}finally{if($stream){$stream.Dispose()};$output.Dispose()}
      if((Get-Item -LiteralPath $partial).Length-ne $row.bytes-or (Get-PackFileHash $partial)-cne $row.sha256){throw 'PACK_CONTENT_MISMATCH'}
      [IO.File]::Move($partial,$target);$created=$false
     }finally{if($created){try{[IO.File]::Delete($partial)}catch{}}}
    }
   }
   return [pscustomobject]@{ok=$true;files=9;pack_sha256=$actualHash;source_manifest_sha256=$ExpectedManifestSha256;recovery_verified=$false}
  }finally{$archive.Dispose()}
 }finally{$source.Dispose()}
}
function New-BackupPack {
 param([string]$RunDirectory,[string]$PackPath)
 $state=Get-PackSource $RunDirectory;$target=Assert-PackPath $PackPath
 if([IO.Path]::GetExtension($target)-cne '.sobae-backup'){throw 'PACK_DESTINATION_REJECTED'}
 $parent=Assert-PackPath ([IO.Path]::GetDirectoryName($target))
 if(-not(Test-Path -LiteralPath $parent -PathType Container)){throw 'PACK_DESTINATION_REJECTED'}
 $manifest=[ordered]@{kind='SOB_AE_DB_PACK_V1';source_manifest_sha256=$state.manifest_sha256;files=@($state.rows|ForEach-Object{[ordered]@{name=$_.name;bytes=$_.bytes;sha256=$_.sha256}})}
 $output=[IO.File]::Open($target,[IO.FileMode]::CreateNew,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
 try{
  $archive=[IO.Compression.ZipArchive]::new($output,[IO.Compression.ZipArchiveMode]::Create,$true)
  try{
   foreach($row in $state.rows){
    $input=[IO.File]::Open((Assert-PackPath $row.source_path),[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    $stream=$archive.CreateEntry($row.name,[IO.Compression.CompressionLevel]::Optimal).Open()
    try{$input.CopyTo($stream)}finally{$stream.Dispose();$input.Dispose()}
   }
   $stream=$archive.CreateEntry('manifest.json',[IO.Compression.CompressionLevel]::Optimal).Open()
   $writer=[IO.StreamWriter]::new($stream,[Text.UTF8Encoding]::new($false))
   try{$writer.Write(($manifest|ConvertTo-Json -Depth 8 -Compress))}finally{$writer.Dispose()}
  }finally{$archive.Dispose()}
 }finally{$output.Dispose()}
 $packHash=Get-PackFileHash $target
 $verified=Test-BackupPack -PackPath $target -ExpectedPackSha256 $packHash -ExpectedManifestSha256 $state.manifest_sha256
 if($verified.ok-isnot [bool]-or $verified.ok-ne $true){throw 'PACK_CONTENT_MISMATCH'}
 return [pscustomobject]@{ok=$true;path=$target;bytes=(Get-Item -LiteralPath $target).Length;pack_sha256=$packHash;source_manifest_sha256=$state.manifest_sha256;files=9;recovery_verified=$false}
}
Export-ModuleMember -Function New-BackupPack,Test-BackupPack,Get-PackFileHash,Assert-PackPath
