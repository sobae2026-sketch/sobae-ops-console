param([ValidateSet('Create','Verify','Extract')][string]$Mode,[string]$RunDirectory,[string]$PackPath,[string]$ExpectedPackSha256,[string]$ExpectedManifestSha256,[string]$ExtractDirectory,[long]$MaxTotalBytes=21474836480,[switch]$ResumeExtraction)
$ErrorActionPreference='Stop'
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
try{
 Import-Module (Join-Path $PSScriptRoot 'BackupPack.psm1') -Force -DisableNameChecking
 if($Mode-eq 'Create'){$result=New-BackupPack -RunDirectory $RunDirectory -PackPath $PackPath}
 else{
  if($ResumeExtraction-and $Mode-cne 'Extract'){throw 'PACK_DESTINATION_REJECTED'}
  if($Mode-eq 'Verify'-and $ExtractDirectory){throw 'PACK_DESTINATION_REJECTED'}
  if($Mode-eq 'Extract'-and -not $ExtractDirectory){throw 'PACK_DESTINATION_REJECTED'}
  $result=Test-BackupPack -PackPath $PackPath -ExpectedPackSha256 $ExpectedPackSha256 -ExpectedManifestSha256 $ExpectedManifestSha256 -ExtractDirectory $ExtractDirectory -MaxTotalBytes $MaxTotalBytes -ResumeExtraction:$ResumeExtraction
 }
 [Console]::WriteLine(($result|ConvertTo-Json -Depth 8 -Compress))
}catch{
 $known=@('PACK_RESUME_CONTENT_MISMATCH','PACK_LINK_REJECTED','PACK_SIZE_MISMATCH','PACK_SOURCE_INVALID','PACK_FILE_SET_INVALID','PACK_MANIFEST_INVALID','PACK_SOURCE_CHANGED','PACK_EXPECTATION_REQUIRED','PACK_HASH_MISMATCH','PACK_ENTRY_REJECTED','PACK_LIMIT_EXCEEDED','PACK_CONTENT_MISMATCH','PACK_DESTINATION_NOT_EMPTY','PACK_DESTINATION_REJECTED')
 $code=if([string]$_.Exception.Message-cin $known){[string]$_.Exception.Message}else{'PACK_COMMAND_FAILED'}
 [Console]::WriteLine((@{ok=$false;code=$code}|ConvertTo-Json -Compress));exit 1
}
