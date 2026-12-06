param([string]$EngineRoot,[string]$EngineManifestSha256,[string]$ResultPath,[switch]$AcceptPlaintext)
$ErrorActionPreference='Stop'
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
Import-Module (Join-Path $PSScriptRoot 'BackupPack.psm1') -Force -DisableNameChecking
Import-Module (Join-Path $PSScriptRoot 'Dialogs.psm1') -Force -DisableNameChecking
. (Join-Path $PSScriptRoot 'Engine.Common.ps1')
$phase='engine_validation'
try{
 $approved=Assert-AgentEngine $EngineRoot $EngineManifestSha256
 . (Join-Path $approved 'ops\Routine.Core.ps1')
 function Read-AdminUrl {
  $plain=Show-AgentSecret 'SOBAE WORKS 本番バックアップ' '管理用接続URLを入力してください。入力は非表示で、Consoleには送信しません。'
  $plain=$plain.Trim();Add-Secret $plain
  $parsed=[uri]$plain
  if(-not $parsed.Query-and -not $parsed.Fragment-and -not $plain.Contains('?')){$plain+='?sslmode=verify-full'}
  $shape=Test-AdminUrlShape $plain
  if(-not $shape.ok){throw 'ADMIN_URL_INPUT_REJECTED'}
  Add-Secret $plain
  return $plain
 }
 $loaded=Read-BackupConfiguration (Join-Path $approved 'config.json')
 $phase='database_capture'
 $capture=Invoke-RoutineProductionBackup -Configuration $loaded.value -Reason Weekly -AcceptPlaintextOnVerifiedVolume:$AcceptPlaintext -ConfigurationProvenance $loaded
 if($capture.database_capture_verified-isnot [bool]-or $capture.database_capture_verified-ne $true){throw 'CAPTURE_FAILED'}
 $phase='pack_build'
 $packDirectory=New-OwnedRunDirectory $loaded.value.BackupRoot 'pack'
 $pack=New-BackupPack -RunDirectory $capture.run_directory -PackPath (Join-Path $packDirectory 'backup.sobae-backup')
 $record=Read-AgentJson (Join-Path $capture.run_directory 'attachments\BACKUP_RECORD.json')
 Write-AgentJsonNew (Join-Path $packDirectory 'PACK_RECEIPT.json') ([ordered]@{kind='SOB_AE_PACK_RECEIPT_V1';pack_sha256=$pack.pack_sha256;source_manifest_sha256=$pack.source_manifest_sha256;runner_commit=$record.runner_commit;pack_encrypted=$false;recovery_verified=$false})
 $guide='このパックは暗号化ではありません。KeePassXCの今回エントリーに添付し、メモ欄へ次の2hashを保管してください。'+[Environment]::NewLine+'pack_sha256='+$pack.pack_sha256+[Environment]::NewLine+'source_manifest_sha256='+$pack.source_manifest_sha256+[Environment]::NewLine+'取り出し後、レビュー済みヘルパーのpack-command.ps1 -Mode Extractへ、外側で保管した2hashと空の出力先を指定します。パック自身から期待hashを作り直さないでください。'+[Environment]::NewLine+'展開結果は旧来の9ファイルです。以後のDB復元はその手順資料に従います。アプリ・鍵・Supabaseサービス全体の復旧キットではありません。'
 [IO.File]::WriteAllText((Join-Path $packDirectory 'PACK_RESTORE_GUIDE.txt'),$guide,[Text.UTF8Encoding]::new($false))
 Write-AgentJsonNew $ResultPath ([ordered]@{
  ok=$true;run_directory=$capture.run_directory;pack_path=$pack.path;accepted_plaintext=[bool]$AcceptPlaintext
  metadata=[ordered]@{
   captured_at=([DateTimeOffset]::Parse($record.backup_taken_at).UtcDateTime.ToString('o'))
   runner_commit=$record.runner_commit;backup_sha256=$record.backup_sha256;baseline_sha256=$record.baseline_sha256
   pack_sha256=$pack.pack_sha256;manifest_sha256=$pack.source_manifest_sha256;bytes=[long]$pack.bytes
  }
  recovery_verified=$false
 })
}catch{
 $code='CAPTURE_FAILED'
 if([string]$_.Exception.Message-cmatch '^ROUTINE_FAILED:([a-z_]+):([A-Z][A-Z0-9_]{1,79})$'){$phase=$Matches[1];$code=$Matches[2]}
 Write-AgentDiagnostic $ResultPath $phase $code
 [Console]::WriteLine('CAPTURE_FAILED')
 exit 1
}
