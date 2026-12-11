# backup-control-safe（Console運用DB専用runner）

`sql/backup-control/migrations/` を、Console専用Authプロジェクトの運用DBにだけ適用するrunnerです。業務DB用の `tools/migrate-safe` とは別で、業務DBの目印がある接続先は拒否します。適用の順序は [sql/backup-control/README.md](../../sql/backup-control/README.md) を参照してください。

実Supabaseに対しては一度も実行していません。確認できたのは使い捨てのPostgreSQL 17.6だけです。

## 準備

Node 24。`npm ci` を `tools/backup-control-safe`、`backend`、`tools/migrate-safe` で実行します。

## コマンド

```powershell
cd tools\backup-control-safe
npm run backup-control -- <command> --environment=<staging|production|local> --target-record=<path> [options]
```

| command | 書込み | 追加の指定 |
| --- | --- | --- |
| `status` | なし | なし |
| `plan` | なし | なし。表示される `plan` を init / migrate に渡す |
| `verify` | なし | なし。構造・binding・初回登録まで一致しなければ失敗 |
| `init` | あり | `--commit=<40桁> --plan=<64桁>` |
| `migrate` | あり | `--commit= --plan=` |
| `bootstrap` | あり | `--commit= --operator-user-id=<UUID> --capabilities=view,devices,capture`。runtime LOGINのパスワードを非表示で2回入力 |
| `set-operator` | あり | `--commit= --operator-user-id= --capabilities=`。無効化は `--disable` |
| `set-capture` | あり | `--commit= --capture=enabled\|disabled` |
| `set-runtime-password` | あり | `--commit=`。パスワードを非表示で2回入力 |

URL、パスワード、確認の省略を指定する引数はありません。表にない引数は接続前に拒否します。出力は1行のJSONで、固定コード・件数・hash・版・オブジェクト名だけです。

書込みは、次をすべて満たすときだけ実行します。

- `--commit` がHEADと一致し、作業ツリーがclean。
- branchがstaging用は `staging`、production用は `main` で、originと同一。
- 画面に出る確認コードを端末で入力した。

## 環境変数（実行するプロセスだけに設定する）

| 名前 | 内容 |
| --- | --- |
| `BACKUP_CONTROL_ADMIN_DATABASE_URL` | 管理者の接続URL。`postgresql://user:password@host:5432/postgres?sslmode=verify-full` の形だけを受け付ける。予約文字はpercent-encodeする |
| `BACKUP_CONTROL_TLS_CA_PEM` | そのプロジェクトのCA証明書（PEM本文）。必須 |
| `BACKUP_CONTROL_ALLOW_PRODUCTION` | productionを対象にするときだけ `1` |

接続先は `db.<project-ref>.supabase.co`（直接接続）か、session pooler（ユーザー名 `postgres.<project-ref>`）の5432番だけです。直接接続は既定でIPv6のみのため、IPv4の回線ではsession poolerを使います（[Supabaseの説明](https://supabase.com/docs/guides/database/connecting-to-postgres)）。CAはダッシュボードの Database Settings > SSL Configuration から取得します。

管理者URLは、コマンド履歴に残さないよう非表示で入力し、終わったら消します。

```powershell
$secure = Read-Host 'admin URL' -AsSecureString
$env:BACKUP_CONTROL_ADMIN_DATABASE_URL = [Net.NetworkCredential]::new('', $secure).Password
$env:BACKUP_CONTROL_TLS_CA_PEM = Get-Content -Raw -LiteralPath '<CAファイル>'
# ... npm run backup-control ...
Remove-Item Env:BACKUP_CONTROL_ADMIN_DATABASE_URL, Env:BACKUP_CONTROL_TLS_CA_PEM
```

## 対象の指定（2系統）

- `targets.json`（Gitで管理し、レビューする）: 環境ごとのproject-ref、運用DBの識別子、取得元binding、書込み可否、取得有効化の可否。
- target record（本人が作り、**リポジトリの外**に置く。中に置くとツリーがcleanでなくなる）: `target-record.example.json` を写し、そのプロジェクトのダッシュボード（Authentication > Users）で読んだユーザーUIDを `auth_anchor_user_id` に書きます。接続URLとは別の経路で対象を確認するためのものです。

`production` は `writes_enabled: false` です。運用DBの適用前保全と復元の手順が確定してレビューされるまで、書込みは `CONTROL_PRODUCTION_BACKUP_PROCEDURE_UNCONFIRMED` で停止します。

## 停止する条件

業務DB、`auth.users` が無いDB、途中状態、別の対象、履歴のchecksum不一致・未知の版・欠番、構造の差（`CONTROL_CATALOG_DRIFT`。schema外の親子・partition関係を含む）、設定の差（下の照合）、planの後の変化、同時実行（`CONTROL_BUSY`）では何も変更せず停止します。初期化と適用は1 transactionで、構造がsnapshotと一致しなければCOMMIT前に戻します。自動修復はありません。

`001_control_plane.sql` はバイト列を変えずに適用します。同ファイルは所有roleの継承を切った後に表を作るため、superuserでない管理者ではそのままでは失敗します。runnerは同じtransaction内で一時的に継承を有効にし、最後に戻します（`src/sqlplan.ts` の登録で、ファイルのchecksumに紐付けています）。手動でSQLを流す手順はありません。

## 操作者と取得可否の照合

`verify` と設定変更の前には、追記専用の監査（`backup_control.admin_events`）を順に再生し、現在の行と照合します（`src/audit.ts`）。`status` は `settings_drift` にコードを表示します。

| code | 内容 |
| --- | --- |
| `CONTROL_OPERATOR_STATE_DRIFT` | 監査に無い操作者（unaudited）、有効状態か capabilities の違い（changed）、行の削除（removed） |
| `CONTROL_CAPTURE_STATE_DRIFT` | 監査に無い取得可否の切替 |
| `CONTROL_AUDIT_HISTORY_BROKEN` | 監査の before / after がつながらない。手で変えた後に管理routineを呼んだ場合もここで分かります |
| `CONTROL_BINDING_SETTINGS_DRIFT` | binding の違い。binding を消して操作者や監査が残る場合も含み、初回登録はやり直せません |

Authアカウントを削除すると、操作者の行はCASCADEで消えます。これだけは監査が無くても正常とし、`auth.users` にそのUUIDが無い場合に限ります。同じUUIDのアカウントを作り直すと `removed` になります。

この判断は、管理roleが `auth.users` の全行を見られる場合にだけできます。そのroleにRLSが適用される場合（今のpolicyが全件を見せていても）、または `id` を読む権限が無い場合は、`status` を含む全コマンドが `CONTROL_AUTH_USERS_NOT_VISIBLE` で停止します。table owner（FORCE RLSでない場合）、BYPASSRLSを持つrole、superuser、RLSの無い表への権限があるroleは通ります。停止を避けるためにRLSを無効にしたり、BYPASSRLSを付けたりしないでください。適切な管理roleで接続し直せない場合は、そこで止めます。実Supabaseの管理roleがこの条件を満たすかは未確認です。

直し方: 監査は書き換えません。手で変えた行を、監査どおりの状態に戻すことをレビューしてから行います。`CONTROL_AUDIT_HISTORY_BROKEN` を解消するコマンドはありません。停止して、レビューを受けた新しい手順を用意してください。

これは検出であり、防止ではありません。管理者権限で行を変えると、次に `verify` を実行するまでAPIはその行に従います。定期実行の仕組みはありません。適用後と、管理操作の前後に実行してください。監査表そのものに書き込める管理者の偽造は検出できません。

## 試験

```powershell
npm run typecheck; npm run lint; npm test
$env:BACKUP_TEST_OPENSSL = 'C:\Program Files\Git\mingw64\bin\openssl.exe'
node tests\db.integration.mjs --run-local-docker <新しい出力先>
node --import tsx tests\snapshot.ts --run-local-docker <新しい出力先>   # SQL変更時にcatalogを作り直す
```

DB試験はラベル付きの使い捨てコンテナだけを作り、削除します。`BACKUP_CONTROL_LOCAL_AUTOTEST=1`（確認コードと入力の省略）は `--environment=local` かつ接続先 `localhost` でだけ働きます。
