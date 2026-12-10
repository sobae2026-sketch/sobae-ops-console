# 1パックの取り出し・展開手順（開発・レビュー用）

この手順は、PCヘルパーで作った .sobae-backup を9ファイルへ戻すためのものです。
DBやアプリの復元を実行する手順ではありません。実D・実KeePassXCでの新経路は未検証で、本番導入はまだできません。

## 期待hashの保管と入手元

添付時の案内に表示される次の2行を、パックと同じKeePassXCエントリーのメモへ記録します。
- pack_sha256: パック全体のSHA-256
- source_manifest_sha256: 元の9ファイルの取得manifestのSHA-256

登録PCのローカルジョブ記録 capture.json にも、metadata.pack_sha256 と metadata.manifest_sha256 が残ります。
Dの派生パックフォルダーには PACK_RECEIPT.json と PACK_RESTORE_GUIDE.txt が作られます。
これらのhashは取得時に確認した記録と照合してください。出所不明のパックと一緒に渡されたreceiptだけで出所を保証しません。
hashは署名ではありません。パック自身や取り出したファイルから期待値を再計算して合わせることは禁止です。

保管完了時には、派生パック本体と取り出し確認用コピーを削除します。
元の9ファイル、世代コピーの保管庫、上のメタデータ記録は保持します。
Dが未暗号化なら元9ファイルは平文のままです。今回の整理はD全体を暗号化したり、すべての平文を削除するものではありません。

## 展開

1. 確認済みの世代コピーをKeePassXCで開き、対象エントリーからパック1個を専用フォルダーへ取り出します。
2. そのエントリーのメモ等で、取得時に確認した2つのhashを用意します。
3. レビュー済みヘルパーが導入されたWindows PCで、次を実行します（導入していないPCは、下の「元PCを失った場合」を使います）。パック・hash・新しい空の展開先は本人が指定します。URLやパスワードは入力しません。

~~~powershell
$ErrorActionPreference = 'Stop'
$agentRoot = Join-Path $env:LOCALAPPDATA 'SobaeWorks\BackupAgent'
$installation = Get-Content -LiteralPath (Join-Path $agentRoot 'installation.json') -Raw -Encoding UTF8 | ConvertFrom-Json
$tool = Join-Path $installation.release_root 'windows\pack-command.ps1'
if (-not (Test-Path -LiteralPath $tool -PathType Leaf)) { throw 'レビュー済みヘルパーを確認してください。' }

$pack = Read-Host '世代コピーから取り出した backup.sobae-backup のフルパス'
$packHash = Read-Host '取得時に保管した pack_sha256'
$manifestHash = Read-Host '取得時に保管した source_manifest_sha256'
if ($packHash -cnotmatch '^[0-9a-f]{64}$' -or $manifestHash -cnotmatch '^[0-9a-f]{64}$') { throw '期待hashの形式が不正です。' }

$destination = Read-Host '新規作成する展開先のフルパス'
if (Test-Path -LiteralPath $destination) { throw '既存フォルダーは使わず、新しい展開先を指定してください。' }
[void](New-Item -ItemType Directory -Path $destination -ErrorAction Stop)

$ps = Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
& $ps -NoProfile -File $tool -Mode Extract -PackPath $pack -ExpectedPackSha256 $packHash -ExpectedManifestSha256 $manifestHash -ExtractDirectory $destination
$extractExit = $LASTEXITCODE
if ($extractExit -ne 0) { throw '展開検査が失敗しました。ファイルを使用せず診断コードを確認してください。' }
~~~

4. 結果の ok=true、files=9、recovery_verified=false を確認します。展開した9件は旧来のDB復旧セットと同じ構成です。
5. 以後の隔離DBへの復元は、展開先の recovery-procedure.md 等の既存手順に従います。パック内の「9添付」という説明は、展開後の9ファイル向けの旧手順です。固定エンジン内の説明を今回書き換えてはいません。
6. 取り出したパックと9コピーは平文です。検査や復元の終了後に、対象を識別した整理手順を使います。業務用の原本や保管庫を削除しないでください。

既定の展開は、空でないフォルダーを拒否します。
ヘルパー内部の中断再開だけが、明示的な ResumeExtraction を使います。既存ファイルがすべて期待名・サイズ・hashに一致する場合だけ続け、不一致や未知のファイルを上書きしません。
一般の復旧で検査失敗を回避するためにこの指定を使わないでください。

## 元PCを失った場合（ヘルパー未導入のPC）の展開

この節は、導入済みヘルパーも installation.json も無いWindows PCで、パックを9件へ展開する手順です。展開だけを行います。PC登録、端末token、運用DB、業務DB、Console、ネットワーク接続は使いません。

### 展開ツール一式と対象版

| ファイル | 役割 |
|---|---|
| pack-command.ps1 | 入口。-Mode Extract を使います |
| BackupPack.psm1 | 唯一の依存モジュール。パックの検査と展開 |
| RECOVERY_KIT.sha256 | 上の2ファイルのSHA-256一覧（manifest） |

- 依存: Windows PowerShell 5.1 と、Windows標準の .NET Framework（System.IO.Compression）。Node.js、PostgreSQL、KeePass以外の追加ソフトは展開には不要です。パックを取り出すためのKeePassXCと、保管庫を開く手段は別に必要です。
- 元の場所: このリポジトリの tools/backup-agent/windows/pack-command.ps1、tools/backup-agent/windows/BackupPack.psm1、tools/backup-agent/RECOVERY_KIT.sha256。3件を1つのフォルダーに平置きします。
- **これは未リリースのsnapshotです。** 現在のGitのHEADには未コミットのこれらのファイルが含まれないため、そのHEADだけからは再取得できません。現時点の入手元は、この作業コピーと、レビュー用に保存した一式だけです。元PCと一緒に失わないよう、本人が一式を別の保管先に控え、manifestのSHA-256を recovery_kit_manifest_sha256 としてKeePassXCのメモ等へ記録してください。控えが無いまま元PCを失うと、この手順では入手できません。
- 正式公開の時に確定して記録するもの: ConsoleリポジトリのURL、レビュー済みcommit、そのcommitのファイルから計算したRECOVERY_KIT.sha256のSHA-256、一式の配布場所と控えの保管者。改行変換でファイルのバイトが変わらないことも、公開したblobから確認します。未確定のcommit値をここには書きません。
- 業務アプリの runner_commit（BACKUP_RECORD.json）は、DBを取得した業務アプリ側の版です。Consoleの展開ツールの版ではありません。ツールの照合には使いません。

### 照合して展開する

期待するmanifestのSHA-256は、一式と一緒に受け取ったファイルから作らず、別に控えた値（レビュー記録、正式公開後はその公開記録）を使います。次のコードは、一式を新しい作業フォルダーへ写し、**実行する写しそのもの**を照合してから展開します。不一致があれば、ツールは1行も実行しません。

~~~powershell
$ErrorActionPreference = 'Stop'
$kit = Read-Host '入手した展開ツール一式のフォルダーのフルパス'
$kitHash = Read-Host '別に控えた recovery_kit_manifest_sha256'
if ($kitHash -cnotmatch '^[0-9a-f]{64}$') { throw 'ツール一式の期待hashの形式が不正です。' }
$work = Read-Host '新規作成する作業フォルダーのフルパス'
if (Test-Path -LiteralPath $work) { throw '既存フォルダーは使わず、新しい作業フォルダーを指定してください。' }
$tool = Join-Path $work 'tool'
[void](New-Item -ItemType Directory -Path $tool -ErrorAction Stop)
foreach ($n in @('RECOVERY_KIT.sha256', 'pack-command.ps1', 'BackupPack.psm1')) {
    [IO.File]::WriteAllBytes((Join-Path $tool $n), [IO.File]::ReadAllBytes((Join-Path $kit $n)))
}
$manifest = Join-Path $tool 'RECOVERY_KIT.sha256'
if ((Get-FileHash -LiteralPath $manifest -Algorithm SHA256).Hash.ToLowerInvariant() -cne $kitHash) { throw '展開ツールのmanifestが期待値と一致しません。実行しません。' }
$lines = @(Get-Content -LiteralPath $manifest | Where-Object { $_ })
if ($lines.Count -ne 2) { throw '展開ツールのmanifestの件数が不正です。実行しません。' }
$seen = @()
foreach ($line in $lines) {
    if ($line -cnotmatch '^([0-9a-f]{64})  (pack-command\.ps1|BackupPack\.psm1)$') { throw '展開ツールのmanifestの行が不正です。実行しません。' }
    $want = $Matches[1]; $name = $Matches[2]
    if ($seen -ccontains $name) { throw '展開ツールのmanifestが重複しています。実行しません。' }
    $seen += $name
    if ((Get-FileHash -LiteralPath (Join-Path $tool $name) -Algorithm SHA256).Hash.ToLowerInvariant() -cne $want) { throw '展開ツールが改変されています。実行しません。' }
}

$pack = Read-Host '世代コピーから取り出した backup.sobae-backup のフルパス'
$packHash = Read-Host '取得時に保管した pack_sha256'
$manifestHash = Read-Host '取得時に保管した source_manifest_sha256'
if ($packHash -cnotmatch '^[0-9a-f]{64}$' -or $manifestHash -cnotmatch '^[0-9a-f]{64}$') { throw '期待hashの形式が不正です。' }
$destination = Join-Path $work 'extracted'
[void](New-Item -ItemType Directory -Path $destination -ErrorAction Stop)
$ps = Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
& $ps -NoProfile -ExecutionPolicy RemoteSigned -File (Join-Path $tool 'pack-command.ps1') -Mode Extract -PackPath $pack -ExpectedPackSha256 $packHash -ExpectedManifestSha256 $manifestHash -ExtractDirectory $destination
$extractExit = $LASTEXITCODE
if ($extractExit -ne 0) { throw '展開検査が失敗しました。ファイルを使用せず診断コードを確認してください。' }
~~~

-ExecutionPolicy RemoteSigned はこの子プロセスにだけ指定し、PCの設定は変えません。組織のポリシーで実行できない場合は、回避せず停止してください。成功時は ok=true、files=9、recovery_verified=false が表示され、作業フォルダーの extracted に9件ができます。期待hash 2件は取得時に保管した記録から入力し、パックから再計算して合わせません。

## 週次保管の中断から戻る

- Dが一時的に見えない場合: 接続と媒体を確認し、Consoleの同じジョブの「登録PCで続ける」を使います。再取得やfailedへの確定はしません。
- 「取得中」表示で通知だけが失敗した場合も、同じ再開リンクを使います。PCで処理が動いていればローカルlockが二重実行を拒否します。終了不明の取得は自動で再実行しません。
- 添付・保存を忘れた場合: 再開の選択画面で「いいえ」を選び、元の保管庫に添付・保存し直します。新しい世代コピーを作り、古い世代・その記録はそのまま残します。
- 既存世代から取り出すだけの場合: 「はい」を選びます。展開後に工程03が失敗した場合も、内容が一致した9コピーを再検査し、その先へ進みます。
- 派生パックの削除後、完了記録で中断した場合: 同じジョブを再開すると、紐づけ済み整理計画と実ファイルの状態を照合して記録を完了します。CheckOnlyは記録を修復しません。
- 平文例外を現在の設定で外した場合: 過去の許可だけで追加コピーは作りません。設定や媒体の承認を確認します。
- 作業用コピー（今回の取得フォルダーの pack-export と export-check）が使えない場合は、画面に固定コードと対象が表示されます。EXPORT_COPY_INCOMPLETE は途中で切れたコピー、EXPORT_PACK_OTHER_SET は別の取得セットの同名パック、EXPORT_COPY_MISMATCH はその他の内容不一致です。「はい」を選んだ場合だけ、表示した作業用コピーを整理して、同じ世代コピーからの取り出しをやり直します。「いいえ」は何も削除せず未完了のままにします。
- 整理は、先に対象の名前・サイズ・観測hashを整理計画（WORK_CLEANUP_PLAN_*.json）へ記録し、直前に再照合してから削除します。観測hashはバックアップの期待hashには使いません。元の9ファイル、派生パック、保管庫、世代コピー、既存の記録は、この整理では削除しません。
- 整理が途中で止まった場合（削除の失敗、Dの切断、取消）は未完了のままです。同じジョブを再開すると残りを表示し、確認後に同じ計画を続けます。計画の後で内容が変わった対象は前の計画では削除せず、改めて確認した場合だけ、前の計画を「置換え」として閉じて新しい計画を作ります。
- 作業用フォルダーの検査時点で、未知の名前のファイル、フォルダー、リンク（ハードリンクを含む）、場所を確認できない対象を検出した場合は、削除を開始せず RETRY_EXPORTS_UNRECOGNIZED で停止します。検査後に対象が増えた場合、その追加対象は削除しません。確認済みの計画対象を整理した後に残存として検出し、WORK_CLEANUP_INCOMPLETE で未完了として停止する場合があります。
- 整理計画は、ジョブ・取得manifestとの結び付け、許可された対象パス、削除対象の観測サイズ・hashとの整合性を検査します。結び付け不整合や禁止パスを拒否し、計画後に内容が変わった対象は前の計画では削除しません。cause等を含む全フィールドの任意改変を検知するものではありません。整合性の異常や未知の対象で停止した場合は、手で削除して成功にせず、固定コードとローカル記録を担当者へ渡してください。
- 工程03や04の記録（固定エンジンが書くもの）が途中までしか書かれていない場合は、自動では直しません。記録を消さずに担当者へ渡してください。
