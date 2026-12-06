param([string]$EngineRoot,[string]$EngineManifestSha256,[string]$CaptureResultPath,[string]$ResultPath,[switch]$CheckOnly,[switch]$AllowPlaintextException)
$ErrorActionPreference='Stop'
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
Import-Module (Join-Path $PSScriptRoot 'BackupPack.psm1') -Force -DisableNameChecking
Import-Module (Join-Path $PSScriptRoot 'Dialogs.psm1') -Force -DisableNameChecking
. (Join-Path $PSScriptRoot 'Engine.Common.ps1')
. (Join-Path $PSScriptRoot 'Vault.Core.ps1')
. (Join-Path $PSScriptRoot 'WorkCopy.ps1')
$phase='state_validation'
try{
 $approved=Assert-AgentEngine $EngineRoot $EngineManifestSha256
 . (Join-Path $approved 'ops\Routine.Core.ps1')
 $loaded=Read-BackupConfiguration (Join-Path $approved 'config.json');$config=$loaded.value
 $capture=Read-AgentJson $CaptureResultPath
 if($capture.ok-isnot [bool]-or $capture.ok-ne $true-or $capture.accepted_plaintext-isnot [bool]){throw 'LOCAL_STATE_INVALID'}
 if($capture.accepted_plaintext-and -not $AllowPlaintextException){throw 'PLAINTEXT_POLICY_REVOKED'}
 [void](Assert-StorageIdentity $config -AcceptPlaintextOnVerifiedVolume:([bool]$capture.accepted_plaintext))
 $state=Assert-CaptureRun $capture.run_directory;$backupRoot=Assert-PackPath $config.BackupRoot
 if([IO.Path]::GetDirectoryName($state.run)-ine $backupRoot){throw 'LOCAL_STATE_INVALID'}
 $packPath=Assert-PackPath $capture.pack_path;$packDirectory=[IO.Path]::GetDirectoryName($packPath)
 $packOwner=Read-AgentJson (Join-Path $packDirectory 'OWNER.json')
 if([IO.Path]::GetDirectoryName($packDirectory)-ine $backupRoot-or $packOwner.kind-cne 'sobae-backup-ops'-or $packOwner.directory-ine $packDirectory-or [IO.Path]::GetFileName($packPath)-cne 'backup.sobae-backup'-or $state.manifest_sha256-cne $capture.metadata.manifest_sha256){throw 'LOCAL_STATE_INVALID'}
 $root=Assert-PackPath ([IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($ResultPath)))
 $verifiedPath=Join-Path $state.run 'EXPORT_VERIFIED.json';$cleanupPath=Join-Path $state.run 'EXPORT_CLEANUP.json'
 if(Test-Path -LiteralPath $packPath){
  if((Get-PackFileHash $packPath)-cne $capture.metadata.pack_sha256){throw 'LOCAL_STATE_INVALID'}
 }elseif(-not(Test-Path -LiteralPath (Join-Path $root 'PACK_CLEANUP_PLAN.json'))-or -not(Test-Path -LiteralPath $verifiedPath)){throw 'LOCAL_STATE_INVALID'}
 $work=Get-AgentWorkCleanupState $root $state $capture.metadata.pack_sha256
 if($work.pending){
  $phase='work_copy_cleanup'
  if($CheckOnly-or (Test-Path -LiteralPath $verifiedPath)){throw 'WORK_CLEANUP_INCOMPLETE'}
  Resume-AgentWorkCleanup $root $state $capture.metadata.pack_sha256 $packPath $work
  $phase='state_validation'
 }
 $attempt=Get-AgentVaultAttempt $root $state $capture.metadata.pack_sha256
 $makeNew=$null-eq $attempt
 if($attempt-and -not(Test-Path -LiteralPath $verifiedPath)-and -not $CheckOnly){
  $choice=Select-AgentVaultResume
  if($choice-ceq 'new'){
   if(Test-Path -LiteralPath $cleanupPath){throw 'LOCAL_STATE_INVALID'}
   $phase='work_copy_cleanup'
   Reset-AgentWorkCopies $root $state $capture.metadata.pack_sha256 $packPath
   $phase='state_validation'
   $makeNew=$true
  }elseif($choice-cne 'existing'){throw 'OPERATOR_CANCELLED'}
 }
 if($makeNew){
  if($CheckOnly){throw 'LOCAL_STATE_INVALID'}
  Start-Process -FilePath 'explorer.exe' -ArgumentList @('/select,',$packPath)
  try{Start-Process -FilePath $config.VaultPath}catch{Confirm-AgentStep -Step 'open-vault' -Text ('KeePassXCから保管庫を開いてください。'+[Environment]::NewLine+$config.VaultPath)}
  Confirm-AgentStep -Step 'attach' -Text ('今回のパック1個をKeePassXCの新規エントリーへ添付してください。'+[Environment]::NewLine+$packPath+[Environment]::NewLine+'メモ欄にも次の2行を記録してください。'+[Environment]::NewLine+'pack_sha256='+$capture.metadata.pack_sha256+[Environment]::NewLine+'source_manifest_sha256='+$state.manifest_sha256+[Environment]::NewLine+'保存し、KeePassXCを完全に終了してからOKを押してください。')
  $phase='vault_copy'
  $attempt=New-AgentVaultAttempt $root $state $config $capture.metadata.pack_sha256 $attempt
 }
 $generation=$attempt.record
 $binding=Assert-VaultBinding $state.run $generation.directory
 $packExportDirectory=Assert-PackPath (Join-Path $state.run 'pack-export')
 $packExport=Join-Path $packExportDirectory 'backup.sobae-backup'
 if(-not(Test-Path -LiteralPath $verifiedPath)){
  if($CheckOnly){throw 'LOCAL_STATE_INVALID'}
  if(-not(Test-Path -LiteralPath $packExportDirectory)){[void][IO.Directory]::CreateDirectory($packExportDirectory)}
  # Every working copy is judged against the retained expectations. A nonempty folder alone never skips the export step.
  $asked=$false;$resets=0
  while($true){
   $phase='work_copy_review'
   $report=Get-AgentWorkReport $state $capture.metadata.pack_sha256 $packPath
   if($report.blocked.Count){Stop-AgentUnknownWork $report}
   if($report.bad.Count){
    $resets++;if($resets-gt 3){throw (Get-AgentWorkCode $report)}
    $phase='work_copy_cleanup'
    Reset-AgentWorkCopies $root $state $capture.metadata.pack_sha256 $packPath
    $asked=$false;continue
   }
   if($report.pack_ready){break}
   if($asked){throw 'EXPORT_FAILED'}
   $copyRecord=Read-AgentJson (Join-Path $generation.directory 'VAULT_COPY_RECORD.json')
   Start-Process -FilePath 'explorer.exe' -ArgumentList $packExportDirectory
   try{Start-Process -FilePath $copyRecord.copy}catch{Confirm-AgentStep -Step 'open-generation' -Text ('KeePassXCから次の世代コピーを開いてください。'+[Environment]::NewLine+$copyRecord.copy)}
   Confirm-AgentStep -Step 'export' -Text ('今回の世代コピーのエントリーから、パック1個を次へ取り出してください。'+[Environment]::NewLine+$packExportDirectory+[Environment]::NewLine+'元のファイル名のまま保存し、KeePassXCを終了してからOKを押してください。')
   Assert-AgentKeePassClosed
   $asked=$true
  }
  Assert-AgentKeePassClosed
  $phase='export_verification'
  [void](Test-BackupPack -PackPath $packExport -ExpectedPackSha256 $capture.metadata.pack_sha256 -ExpectedManifestSha256 $state.manifest_sha256 -ExtractDirectory (Join-Path $state.run 'export-check') -ResumeExtraction)
  $powershell=Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
  & $powershell -NoProfile -File (Join-Path $approved 'ops\03_Test-BackupExport.ps1') -RunDirectory $state.run -VaultGenerationDirectory $generation.directory -ConfirmUserExport
  if($LASTEXITCODE-ne 0){throw 'EXPORT_FAILED'}
 }
 $verified=Read-AgentJson $verifiedPath
 Assert-AgentExportVerified $verified $state $binding
 if(-not(Test-Path -LiteralPath $cleanupPath)){
  if($CheckOnly){throw 'LOCAL_STATE_INVALID'}
  $powershell=Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
  $phase='export_cleanup'
  & $powershell -NoProfile -File (Join-Path $approved 'ops\04_Clear-VerifiedExports.ps1') -RunDirectory $state.run -ConfirmRemoveVerifiedCopies
  if($LASTEXITCODE-ne 0){throw 'CLEANUP_FAILED'}
 }
 $cleanup=Read-AgentJson $cleanupPath;$planPath=Join-Path $state.run 'EXPORT_CLEANUP_PLAN.json'
 $plan=Read-AgentJson $planPath;$copies=Assert-PackPath (Join-Path $state.run 'export-check')
 if($cleanup.plan_sha256-cne (Get-PackFileHash $planPath)-or $plan.kind-cne 'SOB_AE_EXPORT_CLEANUP_PLAN_V1'-or $plan.manifest_sha256-cne $state.manifest_sha256-or $plan.vault_record_sha256-cne $binding.record_sha256-or $plan.export_directory-ine $copies-or (@($plan.expected_names)-join '|')-cne ($script:ExpectedAttachmentNames-join '|')-or @(Get-ChildItem -LiteralPath $copies -Force).Count-ne 0){throw 'LOCAL_STATE_INVALID'}
 if($cleanup.complete-isnot [bool]-or $cleanup.complete-ne $true-or $cleanup.originals_removed-isnot [bool]-or $cleanup.originals_removed-ne $false-or $cleanup.vault_removed-isnot [bool]-or $cleanup.vault_removed-ne $false){throw 'LOCAL_STATE_INVALID'}
 if(Test-Path -LiteralPath $packExport){
  if($CheckOnly){throw 'CLEANUP_FAILED'}
  $checked=Assert-PackPath $packExport
  if($checked-ieq $packPath-or (Get-PackFileHash $checked)-cne $capture.metadata.pack_sha256){throw 'LOCAL_STATE_INVALID'}
  [IO.File]::Delete($checked)
 }
 if((Test-Path -LiteralPath $packExportDirectory)-and @(Get-ChildItem -LiteralPath $packExportDirectory -Force).Count){throw 'CLEANUP_FAILED'}
 [void](Assert-CaptureRun $state.run);[void](Assert-VaultBinding $state.run $generation.directory)
 $phase='pack_cleanup'
 $cleanupHash=Complete-AgentPackCleanup $root $packPath $state $binding $capture.metadata.pack_sha256 -CheckOnly:$CheckOnly
 $result=[ordered]@{ok=$true;matched=9;storage_verified=$true;cleanup_complete=$true;original_pack_removed=$true;pack_cleanup_sha256=$cleanupHash;recovery_verified=$false;vault_generation=$generation.directory;pack_sha256=$capture.metadata.pack_sha256}
 if(Test-Path -LiteralPath $ResultPath){
  $old=Read-AgentJson $ResultPath
  foreach($key in $result.Keys){if($old.$key-cne $result[$key]){throw 'LOCAL_STATE_INVALID'}}
 }else{Write-AgentJsonNew $ResultPath $result}
}catch{
 $known=@('OPERATOR_CANCELLED','LOCAL_STATE_INVALID','CLOSE_KEEPASSXC_BEFORE_COPY','EXPORT_FAILED','CLEANUP_FAILED','AGENT_ENGINE_CHANGED','PLAINTEXT_POLICY_REVOKED','RETRY_EXPORTS_UNRECOGNIZED','EXPORT_COPY_INCOMPLETE','EXPORT_PACK_OTHER_SET','EXPORT_COPY_MISMATCH','WORK_COPY_RESET_CANCELLED','WORK_CLEANUP_INCOMPLETE','WORK_CLEANUP_TARGET_CHANGED','WORK_CLEANUP_STATE_INVALID','PACK_CONTENT_MISMATCH','PACK_RESUME_CONTENT_MISMATCH','PACK_HASH_MISMATCH')
 $code=if([string]$_.Exception.Message-cin $known){[string]$_.Exception.Message}else{'VAULT_STEP_FAILED'}
 Write-AgentDiagnostic $ResultPath $phase $code
 [Console]::WriteLine($code);exit 1
}
