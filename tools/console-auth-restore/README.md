# Console Auth ローカル復元・照合

未初期化の Console Auth Production（ijaytypfodbfxnhhsxmt）から取得した
6 ファイルのセットを、新しい専用 Docker コンテナーへ復元して照合するツールです。
**Nix image/library対応版です。実データの復元、Auth ログイン確認、本番初期化は未実施です。**

## 対象と完了条件

- 対象は manifest.schemas=['auth']、baseline.source_state.state=UNINITIALIZED の 6 ファイルだけ。
  backup_control 導入後の 8 ファイルは拒否します。将来の対応は別レビューです。
- schema.sql の全 DB schema context と auth の data.dump を使います。
  auth 以外のテーブルデータは取得されていないため、Supabase 全体の復元を保証しません。
- 取得時の信頼できる manifest SHA-256 を別に渡し、全ファイルを検証します。
  manifest から期待値を読み直しません。入力一式は保護済み C に独立コピーして再検証します。
- DB の表一覧・owner、extension 名/版/schema、全 role 属性・membership/grantor/options・role settings、
  DB owner/encoding/locale/ACL、全 auth 表の件数/行集合 SHA-256、sequence を比較します。
  行ハッシュは取得ツールと同じ ONLY/to_jsonb/UTF8/sha256/ハッシュ順ソート/改行連結です。
- pg_dump で schema context を再取得し、元 SQL のハッシュと比較します。
  初期コメント内の PG17 クライアント minor 表示と外側の restrict key だけを正規化します。
  関数本文、OWNER、ACL、RLS、Policy、trigger 等は正規化しません。
- extension に含まれる個別オブジェクトの owner/ACL は元の pg_dump に含まれないことがあります。
  「全 platform object の権限を独立証明した」とは扱いません。
- 成功でも auth_login_verified=false、totp_verified=false。
  recovery_verified、Production writes_enabled、元の SQL/migration、既存 backup engine は変更しません。

## 接続先と隔離

クラウド URL、任意のホスト/ポート、既存のコンテナー ID を受け取る引数はありません。
Docker endpoint はこの PC の dockerDesktopLinuxEngine の named pipe に固定。
Docker CLI は固定絶対パス、専用空 config directory、最小環境で実行します。
外部の DOCKER_* / PG* / 接続変数、GIT_*、NODE_OPTIONS 等があれば CLI は停止します。
image は postgres または supabase/postgres の sha256 digest 固定のみ。自動 pull はしません。

専用コンテナーは以下を検査してから SQL を実行します。

- network=none。公開ポートなし。DB は Unix socket だけ。
- 非 root UID/GID、read-only rootfs、cap-drop ALL、no-new-privileges、private IPC。
- memory=1GiB、memory-swap=1GiB（コンテナー swap 無効）、pids=128、log-driver=none。
- PGDATA/socket/tmp は tmpfs。匿名 volume は作らない。
- 入力と生成スクリプトは C の専用 stage を read-only bind mount。Docker socket を渡さない。
- full container ID、ランダム名/label、元 manifest hash、image ID/digest、隔離条件を再検査する。
- schema/データ/role 計画を入れる前に、DB が空であること、PG server_version_num が取得元と完全一致すること、
  encoding/locale と必要な extension version の存在を確認する。

新規の tmpfs DB だけを書き込み対象とします。サーバーは libpq の接続 URL/パスワードを必要としません。
source の DB パスワード、role password/SCRAM、クラウド鍵はコピーしません。
child stderr/生例外は CLI に出さず、固定コードだけを返します。
Docker の全体 prune、既存 volume/network の削除、共有コンテナーの停止はしません。

## ロール計画

roles.json は直接実行しません。plan が PostgreSQL17 用 SQL を生成し、その内容とハッシュをレビューします。
復元時に、検証済み入力から再生成した SQL のハッシュとも一致することを要求します。

- 単一の LOGIN SUPERUSER を initdb の bootstrap role に採用します。複数/不存在なら停止。
- role の元 OID、password/SCRAM は取得対象外。cluster OID の一致は証明しません。
- pg_* の既存 role は再定義しません。最終の属性比較が不一致なら停止します。
- membership と DB ACL は grantor/options まで再生・比較します。
  ロール名・JSON・ACL literal が生成 DO block の区切りと衝突しないようにします。
- role/DB settings は限定した GUC だけ。未確認のライブラリーのロード、認証秘密値、未対応 DB の settings は拒否。
- search_path / 対応するsession_preload_librariesは PostgreSQL にリストを解釈させて FROM CURRENT で保存します。他の設定値の表記は維持します。
- 元の read-only 設定は保存・比較し、復元書き込み用のローカル接続だけ既定値を上書きします。照合は明示した READ ONLY transaction です。
- プラットフォーム特有のロール構成・設定を推測で補いません。未対応なら固定コードで止め、計画をレビューし直します。

## 実行前の手順（独立レビューと commit 後）

1. このツールと計画の独立レビューを終え、許可された commit を作ります。
   restore は同じ reviewed_commit と clean な worktree を要求します。
   未追跡ソースを自動許可する option はありません。
2. Node24、Windows、既存の Docker Desktop Linux Engine を使用します。
3. Docker 設定の Disk image location が C の既定位置であることを人/操作者が確認します。
   この設定と VHDX の対応は自動証明しません。
4. 管理者 PowerShell で取得ツールの Inspect-Workspace.ps1 と、
   windows/Inspect-DockerStorage.ps1 を実行します。
   C の BitLocker、private work root、VHDX の owner/ACL/reparse、WSL swap と Windows pagefile の場所を確認します。
   VHDX の許可先は現在ユーザー・SYSTEM・Administrators のみです。
   VM SID や capability SID は Docker への帰属を証明できないため拒否します。
   SID の形だけでは許可しません。この条件で停止する環境は、実データの復元へ進めません。
   OS 設定/ACL/BitLocker を変更する機能はありません。
5. その JSON を C の保護領域へ保存し、ハッシュを記録します。記録は実行直前 4 時間以内。
6. 互換 image digest・UID/GID・binary path をレビューして固定します。
   PG17.12 の実取得物に、合成試験用 PG17.6 image を流用しません。
7. 5 project の依存を npm ci --ignore-scripts で構築します。

```powershell
npm --prefix backend ci --ignore-scripts
npm --prefix tools/backup-control-safe ci --ignore-scripts
npm --prefix tools/migrate-safe ci --ignore-scripts
npm --prefix tools/console-auth-capture ci --ignore-scripts
npm --prefix tools/console-auth-restore ci --ignore-scripts
```

### plan

管理者 PowerShell、repository root から。入力はすべて C の ConsoleAuthBackupWork 配下です。

```powershell
.\tools\console-auth-restore\Run.ps1 -Command plan -Bundle 'C:\Users\USER\AppData\Local\SobaeWorks\ConsoleAuthBackupWork\EXPORTED\bundle' -ExpectedManifest 'TRUSTED_64_HEX'
```

SQL の内容はチャットへ貼らず、保護されたファイルのままレビューします。
plan は DB に接続せず、専用の restore_plan_UUID directory を C に作ります。

### restore

run-record.example.json を保護領域へ複製し、実パス・digest・レビュー済み commit と hash を確定します。
完成した run-record の信頼できる SHA-256 を独立して保持します。

```powershell
.\tools\console-auth-restore\Run.ps1 -Command restore -RunRecord 'C:\Users\USER\AppData\Local\SobaeWorks\ConsoleAuthBackupWork\RUN\run-record.json' -ExpectedRunRecord 'TRUSTED_64_HEX'
```

例の placeholder は意図的に無効です。実行許可を意味しません。
成功は DB 内容の一致まで。Supabase Auth service / 外部 Auth keys / 実ログイン / TOTP は別工程です。

## 取消・失敗・残留

SIGINT/TERM/HUP を処理し、Docker client の終了を待ってから、自分のコンテナーだけを片付けます。
隔離条件が変わった場合も、識別情報が一致すれば自分のコンテナーを削除します。
識別不明や create の成否が不明な場合は restore.lock を保持し、手動の確認を要求します。
成功 receipt は cleanup と lock 解放が完了して CLI が ok:true を返した場合だけ有効です。
FAILED.json または restore.lock が残った状態の RESULT.json 単独を成功証明にしません。

stage 内の複製した入力/生成 SQL は、成功・失敗とも C の保護領域へ残します。
元の取得物、KeePassXC、取り出し元を削除しません。SSD の消去保証もしません。
後の整理は残留場所を確認して別途行います。

## 開発試験（合成データだけ）

```powershell
npm --prefix tools/console-auth-restore run typecheck
npm --prefix tools/console-auth-restore run lint
npm --prefix tools/console-auth-restore test
node --import ./tools/console-auth-restore/node_modules/tsx/dist/loader.mjs ./tools/console-auth-restore/tests/db.integration.mjs --run-local-docker "$env:LOCALAPPDATA\SobaeWorks\ConsoleAuthBackupWork\restore_synthetic_NEW_UNIQUE_NAME"
```

結合試験は新規の restore_synthetic_* 直下だけ。実 bundle/URL を引数に取りません。
標準PG17.6と、固定Supabase PG17.12/Nixの両方で合成DBを試験します。
Nix用は同じtest scriptに --run-nix-local-docker と新しい restore_synthetic_* を指定します。
後者はextension5種、2 library、role/DB scope・空値・順序・引用符・重複を含みます。
OS の管理者 probe は試験内の dependency で代替します。実 CLI に代替 flag/env はありません。
既存コンテナー/volume/network の一覧と状態を前後比較します。

## 実復元に残る条件

確認済みのNix imageは、reference・UID・GID・binaryを組として許可します。別digest/UID/GID/pathへの組み替えは拒否します。

| 項目 | 値 |
|---|---|
| reference | supabase/postgres@sha256:c90f14afa33a8e5f7c2c3be902446fec8b866be4e198abc535cf404e48a466aa |
| UID:GID | 100:101 |
| binary | /nix/var/nix/profiles/default/bin |
| PG | 17.12 |

このdigestを標準binary pathで使うことや、別imageにNix pathを指定することもできません。
標準形式の既存profileは引き続き使えます。

session_preload_librariesは、supautils / safeupdate の名前だけを受け付けます。
空値、ASCII空白、各名前の二重引用符、順序・重複は保持してPostgreSQLで再生し、catalogも完全比較します。
絶対path、$libdir、.so付き別表記、未知module、escape、引用符内の余分な空白は拒否します。
有効なmoduleがある取得物は、確認済みNix profileとの組合せだけを復元対象にします。
planはSQLを生成するだけで、libraryをロードしません。

元の設定を削ったり比較から除外したりして通すoptionはありません。
保存先のVM権限9件・実VHDXとの束縛、診断v3の実機成功経路は未確認のままです。
今回も本番/Stagingへの接続や実取得物の復元を行っていません。
実Auth/TOTP、外部鍵、全platform hook、source library binary版の一致も未証明です。
コードの対応と実復元開始の承認を混同しないでください。

固定imageのinitdbは、合成名 `bootstrap_$restore_session_preload$` では初期化に失敗しました。
通常の別名bootstrapは確認済みですが、特殊名全般への対応は未検証です。