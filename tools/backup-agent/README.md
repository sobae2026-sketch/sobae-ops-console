# Consoleから使う登録PCヘルパー（段階A）

この版はレビュー前の実装です。クラウドへの適用、PCへの導入、実バックアップの取得、実KeePassXCでの通し確認は行っていません。設定例は無効です。現在の週1回の手動運用は継続してください。

Consoleで明示的に許可した操作者がMFAを確認し、自分の登録PCを選んで取得要求を作ります。PCでは本人の確認後に、固定した既存取得エンジンを実行します。DBの接続URL、dump、KeePassの保管庫やパスワードはConsoleへ送りません。Console側へ送るのはジョブ、日時、版、サイズ、hashなどの許可したメタデータです。

## 実装範囲

- Consoleの /backups 画面と専用API。操作者の明示登録、TOTPの直近10分の確認、5分限りのPC登録票、端末取消、端末と要求に結び付いた単回claimを扱います。
- Windows PowerShell 5.1 / Node 24のローカルヘルパー。待受ポートは持ちません。sobae-backup URIから固定形式のジョブUUIDだけを受け取り、HTTPSで照会してからローカル確認します。
- 端末tokenはWindows DPAPI CurrentUserで保存します。登録PCという制限はヘルパーの登録によるもので、ハードウェア証明や業務DBの接続元制限を実装したものではありません。
- レビュー済み取得エンジンの18ファイルをmanifestと固定hashで照合します。変更されたエンジンは実行しません。
- 既存9ファイルを1つの .sobae-backup にまとめ、KeePassXCへ1添付として保管する補助を行います。世代コピーからその1添付を取り出し、全9ファイルを照合し、既存の取り出し・削除判定を通します。
- 不明な取得終了を自動再試行しません。保管工程はジョブ状態とローカル記録を照合して再開します。成功後の失敗や取消を成功へ戻しません。
- 取得・保管が完了しても recovery_verified=false のままです。
- Dの一時切断は再開可能な停止にし、取得をやり直しません。添付・保存のやり直しは、新しい世代の追記として記録します。
- 完了後、追加した平文パック本体と確認用コピーは削除計画・結果を残して削除します。元の9ファイルと保管庫は保持します。未暗号化のDには元9ファイルの平文が残ります。

パックはZIP形式で、暗号化ファイルではありません。KeePassXCに添付する前と取り出した後の平文について、既存エンジンの媒体確認と削除手順を使います。暗号化を後回しにするユーザー方針は、設定側で許可したうえで、実行ごとにローカル画面で確認する例外です。設定例の allowPlaintextException はfalseです。

この9ファイルはDB復旧セットと手順資料です。アプリのソース・依存・実行環境・元のJWT鍵・Supabase Auth/Storage/Vault・外部Storageを含む完全なアプリ復旧キットではありません。自動の隔離復元、本番復元・切替、緊急時オフライン実行、長期の署名付き保管証明は後続段階です。

展開用の期待hash2件の入手元、1添付から9件へ戻すコード、ヘルパー未導入のPCでの展開（RECOVERY_KIT.sha256 で照合する未リリースの一式）、中断後の選択手順は [RECOVERY_PACK.md](RECOVERY_PACK.md) を参照してください。

途中で切れた作業用コピーや別の取得セットのパックは、原因を表示し、本人の確認後に今回の作業用コピーだけを整理計画に基づいて削除して、取り出しをやり直せます。

未知の対象があれば削除を開始しないという判定は、作業用フォルダーの検査時点のものです。検査後に増えた対象は削除せず、確認済みの計画対象を整理した後に未完了として停止する場合があります。整理計画はジョブ・取得manifest・対象パス・観測サイズとhashの整合性を検査しますが、cause等を含む全フィールドの任意改変を検知するものではありません。詳しい保証範囲は [RECOVERY_PACK.md](RECOVERY_PACK.md) の中断再開手順を参照してください。

## 導入前の必須条件

1. 別担当のレビューを終え、取り込まれたcommitを使います。
2. 運用DBは [sql/backup-control/README.md](../../sql/backup-control/README.md) の順で適用します。対象環境の実TOTP・実HTTPS・operator権限を確認します。取得可否の初期値は無効です。
3. レビュー済みcommitのcleanなコピーと、本人が作った設定を用意します。config.example.json の enabled=false と無効ホストは、そのままでは導入できません。serverOrigin はConsoleの画面ではなく**backendのHTTPS origin**です。

## このPCは本番専用

固定エンジン（routine-k1）の取得元はProductionに固定されています。このPCのヘルパーはProduction用としてだけ導入します。Stagingとの切替や上書き導入の経路はなく、導入済みのPCでは Install-Agent.ps1 が拒否します。Staging向けにUUIDだけを書き換えて使わないでください。

## 導入の手順（本人が実行）

1. 点検だけを行います（何も作らず、接続もしません）。Windows PowerShell 5.1 で:

   `powershell -NoProfile -File tools\backup-agent\windows\Install-Agent.ps1 -ConfigPath <設定>`

   出力の ready が true になるまで進みません。Node 24、子プロセスのPowerShellで標準モジュールが使えるか、設定、固定エンジンのhash、導入先とURIの衝突を表示します。設定を指定すると固定エンジンのファイル（config.jsonを含む）を読んで照合します。
2. 導入します: 同じコマンドに `-Run -ReviewedCommit <40桁>` を足します。
3. ConsoleでMFA確認後にPC登録票を発行し、導入先の Register PC.lnk で入力します。
4. 本人立会いで、合成データと試験用保管庫を使って取得・添付・世代コピー・取り出し・中断再開を通します。その後で週次運用へ切り替えます。

ヘルパーが起動するWindows PowerShellには、Windows標準のモジュールの場所だけを渡します（別のPowerShellのモジュールが混ざると Get-FileHash などが失敗するため）。PCの環境変数は変更しません。

### 点検・導入の停止コード

| コード | 意味と対処 |
| --- | --- |
| NODE_24_REQUIRED / WINDOWS_POWERSHELL_51_REQUIRED | 版を合わせる |
| NATIVE_POWERSHELL_FAILED / NATIVE_MODULES_UNAVAILABLE | 子PowerShellで標準モジュールが使えない。導入しない |
| AGENT_UNSAFE_ENVIRONMENT | NODE_OPTIONS や TLS検証の無効化を外した端末で実行する |
| ENABLED_CONFIGURATION_REQUIRED / SERVER_ORIGIN_PLACEHOLDER / AGENT_CONFIG_* | 設定を直す |
| AGENT_ENGINE_CHANGED / AGENT_DATABASE_POLICY_MISMATCH | 固定エンジンか設定が違う。エンジンを編集しない |
| AGENT_INSTALLATION_ALREADY_EXISTS / PROTOCOL_ALREADY_REGISTERED | 導入済み、または別の登録がある。上書きしない |
| AGENT_INSTALLATION_INCOMPLETE | 下の手順 |

### 導入が途中で止まった場合

自動では削除も上書きもしません。ヘルパーの処理が動いていないことを確認し、点検の destination と uri を記録します。URI登録は最後の工程なので、ファイルだけが残った状態は未完了です。%LOCALAPPDATA%\SobaeWorks\BackupAgent は削除せず別の名前へ変えて保管します。uri が absent でない場合は登録内容を確認してから本人が判断します。端末を登録済みなら、Consoleでその端末を取り消します。

停止するときは、Consoleで端末を取り消し、必要なら取得を無効にします。

設定、レジストリ登録、端末資格情報はローカルユーザー配下です。共有PCや管理者から保護する境界ではありません。設定や固定エンジンを変えた場合は、再レビューと再検証が必要です。既存の導入への上書き更新と自動アップデートは未実装です。

## 非接続の検証

リポジトリ直下から:
- backend: npm --prefix backend run typecheck / lint
- frontend: npm --prefix frontend run build / lint
- Auth: node --import ./backend/node_modules/tsx/dist/loader.mjs --test backend/tests/backup-auth.test.ts backend/tests/backup-mfa-enrollment.test.ts
- PCとパック: node --test tools/backup-agent/tests/protocol.test.mjs tools/backup-agent/tests/pack.test.mjs tools/backup-agent/tests/preflight.test.mjs

pack.testはWindows PowerShellで合成ファイルの生成・展開・破損検出を行います。protocol.testは外部APIと取得I/Oを模擬しますが、DPAPIの試験はWindows本体を使います。

native-adapter.integration.mjsは --engine-snapshot と固定した既存エンジンのコードパスを明示したときだけ動きます。通常の保管工程、既存エンジンの世代コピー・旧03/04と、新PowerShellの中断再開・整理を実行します。ただし対話・OS起動・取得・媒体観測は合成スタブ、保管庫はダミーバイトです。実D、実DB、実KeePassXCの通し試験ではありません。

control-db.integration.mjsは --run-local-docker と新しい出力先を明示した場合だけ、合成Authと専用PostgreSQL17.6で、正式runnerによる初期化・初回登録の後に権限・ジョブを試験します。固有ラベルと完全IDの資源だけを後片付けします。ブラウザ試験は実Chromeと実UI/API/DBですが、AuthのHTTP応答とバックアップ報告は合成です。実Supabaseログインの結果とは数えません。

画面は本番未導入・実KeePass未検証と無効理由を表示します。MFA登録を閉じると、この画面で作った未検証因子だけを取り消し、取消不能時は未完了として残します。既存の検証済み因子や他の未検証因子は自動削除しません。取得無効化は未claimの発行済み要求にも効きますが、既に動くローカル処理を遠隔停止するものではありません。

## 失敗時

コードが分からない場合や取得の終了が不明な場合は再実行せず、ローカルの診断・ジョブUUID・固定コードを確認してください。URL、パスワード、保管庫、dumpをチャットやGitへ送らないでください。active.lockは残存プロセスと実終了を確認してから扱います。履歴を消して成功を作り直す操作はありません。
