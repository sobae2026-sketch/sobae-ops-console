# Local vault state helpers. No network, no arbitrary commands, no recursive deletion.
function Test-AgentNine($Value){return (($Value-is [int]-or $Value-is [long])-and $Value-eq 9)}
function Get-AgentVaultAttempt([string]$Root,$State,[string]$PackHash){
 $first=Join-Path $Root 'vault-generation.json'
 $retries=@(Get-ChildItem -LiteralPath $Root -Filter 'vault-generation-retry-*.json' -File|Sort-Object Name)
 if(-not(Test-Path -LiteralPath $first)){if($retries.Count){throw 'LOCAL_STATE_INVALID'};return $null}
 $paths=@($first)+@($retries|ForEach-Object{$_.FullName});$previous=$null;$last=$null
 for($i=0;$i-lt $paths.Count;$i++){
  if($i-gt 0-and [IO.Path]::GetFileName($paths[$i])-cne ('vault-generation-retry-{0:D6}.json'-f $i)){throw 'LOCAL_STATE_INVALID'}
  $record=Read-AgentJson $paths[$i]
  if($record.kind-cne 'SOB_AE_VAULT_ATTEMPT_V1'-or ($record.sequence-isnot [int]-and $record.sequence-isnot [long])-or $record.sequence-ne ($i+1)-or $record.previous_sha256-cne $previous-or $record.manifest_sha256-cne $State.manifest_sha256-or $record.pack_sha256-cne $PackHash){throw 'LOCAL_STATE_INVALID'}
  $binding=Assert-VaultBinding $State.run $record.directory
  if($binding.copy_sha256-cne $record.copy_sha256){throw 'LOCAL_STATE_INVALID'}
  $previous=Get-PackFileHash $paths[$i];$last=[pscustomobject]@{record=$record;path=$paths[$i];sha256=$previous}
 }
 return $last
}
function New-AgentVaultAttempt([string]$Root,$State,$Configuration,[string]$PackHash,$Previous){
 $copy=New-VaultGeneration -VaultPath $Configuration.VaultPath -GenerationRoot $Configuration.VaultGenerationRoot -RunDirectory $State.run
 $sequence=if($Previous){[int]$Previous.record.sequence+1}else{1}
 $name=if($sequence-eq 1){'vault-generation.json'}else{'vault-generation-retry-{0:D6}.json'-f ($sequence-1)}
 $path=Join-Path $Root $name
 $record=[ordered]@{kind='SOB_AE_VAULT_ATTEMPT_V1';sequence=$sequence;previous_sha256=$(if($Previous){$Previous.sha256}else{$null});manifest_sha256=$State.manifest_sha256;pack_sha256=$PackHash;directory=[IO.Path]::GetDirectoryName($copy.copy);copy_sha256=$copy.sha256}
 Write-AgentJsonNew $path $record
 return [pscustomobject]@{record=[pscustomobject]$record;path=$path;sha256=(Get-PackFileHash $path)}
}
function Assert-AgentExportVerified($Verified,$State,$Binding){
 if($Verified.kind-cne 'SOB_AE_VALID_D_CAPTURE_V2'-or -not(Test-AgentNine $Verified.expected)-or -not(Test-AgentNine $Verified.matched)-or $Verified.attachment_roundtrip_bytes_verified-isnot [bool]-or $Verified.attachment_roundtrip_bytes_verified-ne $true-or $Verified.manual_vault_steps_declared_by_operator-isnot [bool]-or $Verified.manual_vault_steps_declared_by_operator-ne $true-or $Verified.vault_copy_record_sha256-cne $Binding.record_sha256-or $Verified.valid_D_capture-isnot [bool]-or $Verified.valid_D_capture-ne $true-or $Verified.backup_manifest_sha256-cne $State.manifest_sha256-or $Verified.vault_copy_sha256-cne $Binding.copy_sha256-or $Verified.vault_generation_directory-ine $Binding.directory){throw 'LOCAL_STATE_INVALID'}
}
function Complete-AgentPackCleanup([string]$Root,[string]$PackPath,$State,$Binding,[string]$PackHash,[switch]$CheckOnly){
 $planPath=Join-Path $Root 'PACK_CLEANUP_PLAN.json';$receiptPath=Join-Path $Root 'PACK_CLEANUP.json'
 $ownerPath=Join-Path ([IO.Path]::GetDirectoryName($PackPath)) 'OWNER.json'
 $wanted=[ordered]@{kind='SOB_AE_PACK_CLEANUP_PLAN_V1';pack_path=$PackPath;pack_sha256=$PackHash;manifest_sha256=$State.manifest_sha256;vault_record_sha256=$Binding.record_sha256;pack_owner_sha256=(Get-PackFileHash $ownerPath)}
 if(-not(Test-Path -LiteralPath $planPath)){
  if($CheckOnly-or -not(Test-Path -LiteralPath $PackPath)){throw 'LOCAL_STATE_INVALID'}
  if((Get-PackFileHash $PackPath)-cne $PackHash){throw 'LOCAL_STATE_INVALID'}
  Write-AgentJsonNew $planPath $wanted
 }
 $plan=Read-AgentJson $planPath
 if(@($plan.PSObject.Properties).Count-ne $wanted.Count){throw 'LOCAL_STATE_INVALID'}
 foreach($key in $wanted.Keys){if($plan.$key-cne $wanted[$key]){throw 'LOCAL_STATE_INVALID'}}
 if(Test-Path -LiteralPath $PackPath){
  if($CheckOnly-or (Get-PackFileHash $PackPath)-cne $PackHash){throw 'CLEANUP_FAILED'}
  [IO.File]::Delete((Assert-PackPath $PackPath))
 }
 if(Test-Path -LiteralPath $PackPath){throw 'CLEANUP_FAILED'}
 $planHash=Get-PackFileHash $planPath
 if(-not(Test-Path -LiteralPath $receiptPath)){
  if($CheckOnly){throw 'CLEANUP_FAILED'}
  Write-AgentJsonNew $receiptPath ([ordered]@{kind='SOB_AE_PACK_CLEANUP_V1';plan_sha256=$planHash;original_pack_removed=$true;source_nine_files_retained=$true;recovery_verified=$false;completed_at=(Get-Date).ToUniversalTime().ToString('o')})
 }
 $receipt=Read-AgentJson $receiptPath
 if($receipt.kind-cne 'SOB_AE_PACK_CLEANUP_V1'-or $receipt.plan_sha256-cne $planHash-or $receipt.original_pack_removed-isnot [bool]-or $receipt.original_pack_removed-ne $true-or $receipt.source_nine_files_retained-isnot [bool]-or $receipt.source_nine_files_retained-ne $true-or $receipt.recovery_verified-isnot [bool]-or $receipt.recovery_verified-ne $false){throw 'LOCAL_STATE_INVALID'}
 return Get-PackFileHash $receiptPath
}
