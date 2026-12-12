# Console Auth Production の読み取り取得

Console Auth 専用の保全取得ツールです。対象は固定の Production project
`ijaytypfodbfxnhhsxmt` です。Windows、Node 24、PostgreSQL 17 のクライアントを使います。
コマンドは `preflight`、`capture`、`verify-files` だけです。
DB 初期化、設定変更、ロール作成、復元、KeePassXC の変更は実行しません。

実装は独立レビュー待ちです。今回の開発では本番接続・本番取得を実行していません。
実行用の未追跡ソースを自動で許可する機能はありません。レビュー後に commit し、
レビュー対象と同じ HEAD と clean な worktree で実行してください。
commit 一致は機械的な確認であり、人のレビュー完了を保証するものではありません。

## 取得範囲

- `schema.sql`: backup_control 以外の DB 全体の schema。owner、ACL を保持します。
- `data.dump`: auth と、初期化済みなら backup_control_meta の data-only custom archive。
- 初期化済みの場合の `control-schema.sql`、`control-data.dump`:
  backup_control 専用の schema と data-only custom archive。
- `roles.json`: role 属性・membership・DB/role settings。role password は取得しません。
  SQL の自動再生スクリプトではありません。
- `baseline.json`: 対象、DB catalog、表ごとの件数・行集合ハッシュ、sequence 状態、DDL ハッシュ。
  pg_dump / server minor / Node の実版、入力 record/freeze/CA の生バイト SHA-256、
  4 プロジェクトの lock hash と実インストール版も保存します。
  coordinator の transaction_read_only は SELECT した観測値です。
  pg_dump 自身の session 設定値は観測していないため null と記録します。
- `ca.pem`、`manifest.json`: 使用した公開 CA とファイル検証情報。

表のデータは同じ exported snapshot を使います。role・DDL・sequence は取得前後を照合します。
sequence の変化は停止理由になります。Auth 利用により sequence が変わる構成では静穏時間が必要です。
DDL・role・Auth 設定の変更と Auth 利用の静穏（auth-quiet）は、最長 4 時間の明示記録を要求します。
ログイン・token 更新・他クライアントの refresh を含めて静穏時間を確保してください。
既存 session の強制削除や Auth の書き込みによる停止はツールで行いません。
凍結記録は操作者の申告であり、途中で変更して元に戻す操作や外部設定の無変更を自動証明しません。

Auth は全表の SELECT と RLS 非適用を要求します。管理者に RLS が適用される場合、
true policy があっても取得しません。
運用 DB は既存 runner の status/plan による catalog・監査状態の一致を先に要求します。
backup_control のみ、既存 owner へ SET ROLE し、正規の全行 SELECT policy を確認して
`--enable-row-security` を使います。RLS の無効化や権限追加は行いません。
元の 001/002 SQL、Production の writes_enabled=false は変更しません。

これは Supabase 全体の復元可能性を保証するバックアップではありません。
Auth の暗号化された保存値が含まれても、外部の Auth 設定・JWT/暗号化キー・SMTP・OAuth・
role password は別管理です。large object、foreign server、subscription、
対象外の非空 Vault/Storage、対象 schema をまたぐ FK/継承、
非対応 extension、業務 DB の識別子を検出した場合は停止します。
公開 schema の context は保存しますが、対象 schema 以外のデータは取得しません。

## 実行前の準備

1. 独立レビューと commit を終えます。本番接続は今回の提出物に含まれる試験とは別の作業です。
2. 各取得の実行直前に、下記の npm ci をすべて実行します。結果を秘密のない実施記録へ残します。
   既存共有モジュールの依存も必要です。失敗時は停止します。

   ```powershell
   npm --prefix backend ci --ignore-scripts
   npm --prefix tools/backup-control-safe ci --ignore-scripts
   npm --prefix tools/migrate-safe ci --ignore-scripts
   npm --prefix tools/console-auth-capture ci --ignore-scripts
   ```

   起動時に実インストール版と lock の版を照合し、不一致は停止します。
   baseline の版・hash は由来情報であり、node_modules 全バイトの署名検証ではありません。
   信頼できるローカル環境で npm ci した直後のものを使ってください。

3. 固定のクライアント `C:\Program Files\PostgreSQL\17\bin\pg_dump.exe` を確認します。
4. 同じ Windows ユーザーの「管理者として実行」した PowerShell を使います。
   Node は `C:\Program Files\nodejs\node.exe` の v24 が必要です。
5. 保存先は C のみです:
   `%LOCALAPPDATA%\SobaeWorks\ConsoleAuthBackupWork`。
   C の BitLocker が 100%・保護 On、空き 1GiB 以上、祖先に reparse point がないこと、
   保存先の継承停止・owner と ACL が本人/SYSTEM/Administrators だけであることを照合します。
   root の owner は現在の本人 SID に限定します。子の owner は本人/SYSTEM/Administrators を許可します。
   世代内の scratch/bundle と各ファイルの ACL・全 reparse tag も PowerShell で確認します。
   RECEIPT.json / manifest.json の作成後にも、lock を保持して世代全体を再検査します。
   ツールは ACL や BitLocker を変更しません。probe 不可・管理者 token なしも停止します。
6. 実際の Supabase Dashboard で対象 project、Auth の既知ユーザー UID、接続先、
   その project の公開 CA と SHA-256 を確認します。サンプルを repository 外の C 保護領域に複製し、
   `target-record.example.json` の placeholder を置き換えます。
   endpoint は direct DNS または session pooler、port は 5432、DB は postgres に固定です。
   CA のハッシュはファイルの生バイト列に対する SHA-256 です。改行もハッシュに影響します。
   テスト fixture の公開 CA を本番確認の代用にしないでください。
7. `freeze-record.example.json` を repository 外に作成します。
   UTC/offset 付き ISO 日時で、現在を含む最長 4 時間の期間と実際の変更凍結を記録します。
   scopes は auth-quiet / auth-settings / database-ddl / roles の 4 つすべてが必要です。
   target record、CA、freeze record は regular file、hardlink/reparse point なしを要求します。
   DB password はこれらの JSON に書きません。

## コマンド

repository root から実行します。以下の C:\private は実際の保護済み入力フォルダーへ置換します。
パスワード、URL をコマンド引数に書かないでください。

```powershell
.\tools\console-auth-capture\Run.ps1 -Command preflight -TargetRecord C:\private\target.json -CaFile C:\private\ca.pem -FreezeRecord C:\private\freeze.json
```

preflight は入力・CA・保存先を確認し、DB に接続しません。
capture は指定 commit と全 worktree の clean 状態、CLI ソースが追跡済みであることも確認します。

```powershell
$reviewedCommit = 'REPLACE_WITH_REVIEWED_40_HEX_COMMIT'
.\tools\console-auth-capture\Run.ps1 -Command capture -TargetRecord C:\private\target.json -CaFile C:\private\ca.pem -FreezeRecord C:\private\freeze.json -ReviewedCommit $reviewedCommit
```

preflight 後に RAW の Console Auth Production postgres password を非表示で入力します。
URL-encode 済み文字列や接続 URL を入力しないでください。
wrapper が一度だけ encode し、Node プロセスへ一時的な環境変数として渡します。
Node は接続 option に取り出した直後（URL が不正ならその検証前）に、その環境変数を削除します。
wrapper 自身の変数も終了時に消去します。pg_dump には必要な PGPASSWORD だけを最小環境で渡します。
Git は固定の絶対パスを使い、DB URL/password を含む親環境を継承しません。
外部からの GIT_* 環境変数は値が空でも拒否し、global/system Git config の読み込みも無効化します。
ローカル設定に対しては worktree を明示し、fsmonitor / ignoreStat / untrackedCache を無効化し、
core.excludesFile を NUL に固定します。index の assume-unchanged / skip-worktree / unmerged を拒否します。
未追跡の検査は各 directory の .gitignore だけを使い、info/exclude で隠した追加ファイルも拒否します。
Git の所有者判定を通せない場合は CAPTURE_GIT_UNAVAILABLE で停止します。
safe.directory の全許可や所有者検査の迂回はしません。
password はプロセスメモリー/環境に一時的に存在します。端末の transcript や画面収録は使わないでください。
既存の DATABASE_URL、BACKUP_CONTROL_DATABASE_URL、KeePassXC、固定 backup engine 設定は使いません。

成功出力の directory と manifest_sha256、および stage の RECEIPT.json を保管します。
manifest.json が完了 marker で、その確定まで capture.lock を保持します。
manifest と receipt の最終 ACL 再検査、lock 解放まで成功した場合にだけ capture 成功を返します。部分出力、FAILED.json のある世代、
manifest のない世代は取得成功として使いません。

```powershell
.\tools\console-auth-capture\Run.ps1 -Command verify-files -Directory C:\Users\USER\AppData\Local\SobaeWorks\ConsoleAuthBackupWork\capture_GENERATION\bundle -ExpectedManifest REPLACE_WITH_TRUSTED_64_HEX_HASH
```

verify-files は DB 接続なしで全ファイルを検証します。manifest から読み直したハッシュを
ExpectedManifest に流用せず、取得時の別保管 receipt/出力値を使ってください。
余計なファイル、欠落、改変、リンクを拒否します。
CLI は work root の capture.lock を検証の前後に確認し、存在すれば CAPTURE_INCOMPLETE で拒否します。
FAILED.json を書けず manifest を除去できなかった世代も、lock が残る間は検証できません。
他の取得が進行中の場合も停止するので、その終了または手動 cleanup の完了後に再検証してください。
copy 後にも同じハッシュを照合します。

## KeePassXC 保管と復元確認への引き渡し

1. 完了した bundle の全ファイルを、世代ごとの KeePassXC entry の添付にします。
   未初期化は manifest 込み 6 個、初期化済みは 8 個です。RECEIPT と入力記録も別途保持します。
2. KDBX を C に保存し、閉じて再度開けることを確認します。マスター秘密情報は別管理します。
3. D:\backup_復元\ConsoleAuthEncrypted には暗号化済み KDBX のみを世代別にコピーします。
   平文 dump/SQL、key file、password を D にコピーしません。
4. D の KDBX を再オープンし、添付一式を C の保護領域の新規フォルダーへ export して
   verify-files を実行します。C の暗号化コピーと信頼できる receipt も保持します。
5. 次の独立した復元確認では、ネットワークを制限した新規ローカル DB へ復元します。
   SQL restore は source のコードを実行し得ます。対象/source の信頼性を確認し、
   接続先・role・keys をローカル用として別途準備します。本番へ再生しません。
   本ツールには復元コマンドはありません。

KeePassXC への実データ登録・D の実世代コピー・実 Supabase Auth/TOTP の復元は今回未実施です。
既存の固定 business backup engine、SYSTEM_DRIVE_OUTPUT_REJECTED、recovery_verified は変更しません。
復元が終わるまで recovery_verified を true にしません。

## 失敗時

固定コードだけを返します。driver/pg_dump の生の例外・stderr・接続 URL は保存しません。
pg_dump は終了コード 0 でも stderr があれば停止します。原因の調査で秘密をログへ出さないでください。
timeout / cancel / 出力上限で子プロセスを終了させ、OS の close を待ってから後始末します。
SIGINT / SIGTERM / SIGHUP を取消として扱います。
失敗時は、その実行で排他的に作った世代の既知ファイルだけを削除します。
Auth dump、schema、roles、baseline、scratch、部分 manifest、receipt が対象です。
既存の別世代や未知のファイルを再帰削除せず、FAILED.json に削除結果を記録します。
削除不能・未知ファイル・link・lock 解放失敗は CAPTURE_CLEANUP_REQUIRED となります。
この場合は lock を自動解放せず、旧プロセスの終了と対象世代を人が確認して対処します。
強制終了・電源断では後始末が走らず、ファイルや lock が残る場合があります。
その場合も旧プロセスの終了、C の保護、当該 FAILED/不完全世代を確認し、
その世代のファイルだけを手作業で除去してから lock を解消します。
SSD 上の安全な消去を保証する処理ではありません。C の BitLocker 保護を維持してください。
既存世代への上書きはしません。誤った CA や権限不足の回避に検証を無効化しないでください。

## 開発試験

```powershell
npm --prefix tools/console-auth-capture run typecheck
npm --prefix tools/console-auth-capture run lint
npm --prefix tools/console-auth-capture test
$env:BACKUP_TEST_OPENSSL = 'C:\Program Files\Git\mingw64\bin\openssl.exe'
node --import ./tools/console-auth-capture/node_modules/tsx/dist/loader.mjs ./tools/console-auth-capture/tests/db.integration.mjs --run-local-docker "$env:LOCALAPPDATA\SobaeWorks\ConsoleAuthBackupWork\capture_impl_test_NEW_UNIQUE_NAME"
```

DB 結合試験は明示 flag 必須で、新規のローカル Docker PostgreSQL にだけ書き込みます。
合成 Auth fixture と既存 001/002 の init/bootstrap を使用します。
TLS、read-only、共通 snapshot、変更検出、失敗世代、実 pg_dump/pg_restore、
初期化前後の復元照合を確認します。
成功経路の storage attestation は Core の test dependency で代替します。
CLI にその代替の option/env はありません。
実機 probe の管理者成功経路・実 Supabase の版/権限・外部 keys を伴う Auth/TOTP 復元は別の確認です。
実 Supabase の extension allowlist と全 schema dump 権限は未確認です。
pg_graphql / pgjwt 等が存在する場合、現在は CAPTURE_EXTENSION_UNSUPPORTED で停止します。
実 catalog を確認して復元方針をレビューするまで allowlist や対象 schema を緩めません。
取得 archive の data と baseline digest の一致は、後続の実復元で照合します。
取得だけで復元検証済みとは扱いません。

参考: [PostgreSQL 17 pg_dump](https://www.postgresql.org/docs/17/app-pgdump.html)、
[Supabase Database Backups](https://supabase.com/docs/guides/platform/backups)、
[KeePassXC User Guide](https://keepassxc.org/docs/KeePassXC_UserGuide)。
