# Console専用の運用メタデータDB

この系列は業務DBのConsole Migration 01〜13とは別です。`sql/migrations` へ混ぜません。バックアップ・端末・ジョブは、Console専用Authプロジェクトの別schema `backup_control` に置きます。

**Staging / Productionへは適用していません。** 適用は [tools/backup-control-safe](../../tools/backup-control-safe/README.md) の正式runnerだけで行います。SQLをクラウドへ手動で流す手順はありません。

## ファイル

- `001_control_plane.sql`: 表、RLS、routine、API用role。変更しません。
- `002_operations_roles.sql`: runtime LOGIN `sobae_backup_control_executor`（API用roleのmembershipだけ）、追記専用の `admin_events`、初回登録・操作者・取得可否の管理routine。新しいオブジェクトの追加だけで、001の定義は置き換えません。

runnerは適用の記録を `backup_control_meta`（対象の識別と履歴、追記専用）に残します。

## 権限とAPI接続

- 権限は、管理routineで明示登録したAuth UUIDだけに付与します。初回ログインを自動で管理者にしません。
- APIの接続は `sobae_backup_control_executor` だけを使います。表への直接DMLはできません。変更操作はTOTP（aal2）が必須です。
- backendの環境変数は `BACKUP_CONTROL_DATABASE_URL`、`BACKUP_CONTROL_PROJECT_REF`（`SUPABASE_URL` と同じproject）、`BACKUP_CONTROL_TLS_CA_PEM`（公開CAだけ。秘密鍵は置かない）。URLは `sslmode=verify-full` が必須で、IPアドレス指定は拒否します。
- pooler経由のユーザー名は `sobae_backup_control_executor.<project-ref>` です（[Supabaseの説明](https://supabase.com/docs/guides/database/connecting-to-postgres)）。driverは `prepare: false` です。実Supabaseのpoolerでこのroleが接続できることは未確認です。
- 未設定なら新機能だけが503になり、法人・事業所管理は従来どおりです。

## 適用の順序

この順を飛ばしません。各段階は本人が実行します。

### 1. Staging（取得は無効のまま）

1. レビュー済みの変更を `staging` に取り込み、そのcommitのcleanなコピーを用意する。
2. 対象はConsole Auth Staging（`tbpsvdchvedykufahwgy`）。ダッシュボードで最新バックアップの有無と日時を確認して記録する。保全できない状態で進めるかどうかは本人が判断し、記録する。
3. target recordを作る（UIDはこのプロジェクトのダッシュボードで読む）。
4. `status` → `UNINITIALIZED` を確認。`plan` → `init --commit --plan` → `bootstrap` → `status` → `verify`。
5. backendへ3つの環境変数を設定して再デプロイする。
6. 実HTTPSと実TOTPで画面を開き、履歴が表示され、DBの接続roleが `sobae_backup_control_executor` であることを確認する。`capture_enabled=false` のままにする（Stagingのprofileは有効化を拒否します）。

停止条件: `status` が想定外、`CONTROL_AUTH_USERS_NOT_VISIBLE`（管理roleが `auth.users` の全行を見られない。RLSの無効化やBYPASSRLSの付与で回避しない）、`CONTROL_SERVER_VERSION_UNSUPPORTED`（runnerはPostgreSQL 17を要求）、`CONTROL_ADMIN_ROLE_UNSUPPORTED`、`CONTROL_CATALOG_DRIFT`。固定コードを記録して止め、手で直しません。

### 2. Production

**現在は進めません。** 運用DBはAuthと同じDBにあり、適用前保全と復元の手順が確定していません。runnerも `CONTROL_PRODUCTION_BACKUP_PROCEDURE_UNCONFIRMED` で書込みを拒否します。

確定させる内容（提案。コマンドは未作成・未検証）:

- 保全の範囲: `auth` schema、`backup_control` / `backup_control_meta` schema、関係するroleの定義（パスワードは含めない）。業務DB向けの9ファイル取得では代用しません。
- 保存先は `D:\backup_復元` 配下。取得後にファイル一覧とhashを記録し、隔離した別DBへ復元して中身を確認する。
- 復元案: 本番のAuthを直接巻き戻すと利用者のアカウントも戻ります。第一の対処は下の「停止」とし、DBの復元は隔離先で確認してから別途判断する。

手順がレビューで確定したら、`targets.json` の `writes_enabled` を変えるcommitをレビューし、Stagingと同じ版で実行します。

## 停止と無効化

| 目的 | 方法 | 範囲 |
| --- | --- | --- |
| 新しい取得を止める | `set-capture --capture=disabled` | 未claimの発行済み要求にも効く。PCで動き始めた処理は止まらない |
| 操作者を外す | `set-operator --operator-user-id=… --disable` | そのAuth UUIDの権限 |
| 機能全体を止める | backendの `BACKUP_CONTROL_DATABASE_URL` を外して再デプロイ | 新機能が503。DBは変更しない |

`set-capture` と `set-operator` は、構造の差または操作者・取得可否の監査との差があると停止します。差があるときは3つ目を使い、[runnerのREADME](../../tools/backup-control-safe/README.md) の照合の節に従います。

`verify` は適用後に加えて、管理操作の前後にも実行します。手作業の変更はAPI側では防げず、`verify` で検出します。適用済みのschemaを消すdown migrationはありません。

## クラウドで未確認の事項

PostgreSQLの版、管理roleの属性とdefault privileges、`auth.users` への権限とRLSの適用（`row_security_active`）、独自roleのpooler接続、パスワード設定文（SCRAM verifier。平文は送らない）がサーバーのログに残るか、両プロジェクトの実際の構造、operatorのUUID、backendのorigin。
