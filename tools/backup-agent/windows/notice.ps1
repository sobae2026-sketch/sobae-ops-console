param([string]$Code)
Add-Type -AssemblyName System.Windows.Forms
$messages=@{
 AGENT_ENROLLED='PCの登録が完了しました。ConsoleのPC一覧を更新してください。'
 AGENT_STORAGE_COMPLETED='取得・保管庫からの取出し照合が完了し、派生パックと確認用コピーを削除しました。元の9ファイルはDに保持しています。未暗号化のDには平文が残ります。このセットの実DB復元は未実施です。'
 AGENT_LOCAL_FILES_NOT_READY='ローカルの取得ファイルを確認できません。Dの接続・アクセス権・記録を確認し、同じジョブの「登録PCで続ける」から再開してください。再取得や失敗確定はしていません。'
 AGENT_PLAINTEXT_POLICY_REVOKED='現在の設定では平文の例外を許可していません。追加コピーは作成しません。媒体の暗号化状態か設定の承認を確認してください。'
 AGENT_ALREADY_RUNNING='このPCで別の処理が実行中です。終了状態を確認してください。'
 AGENT_ALREADY_REGISTERED='このPCは登録済みです。再登録する場合は旧端末の失効と復旧手順を確認してください。'
 AGENT_CAPTURE_EXIT_UNCONFIRMED='取得の実終了を確認できません。再取得せず、今回のローカル実行記録を確認してください。'
 AGENT_NATIVE_NOT_COMPLETE='PCでの操作は未完了です。KeePassXCの保存・終了、取出し先、ローカル実行記録を確認してください。'
 AGENT_REMOTE_REJECTED='実行許可を確認できません。端末の失効状態、権限、開始期限をConsoleで確認してください。'
 AGENT_NETWORK_FAILED='Consoleに接続できません。成功と推定せず、接続回復後に履歴と今回の実行記録を確認してください。'
}
$text=if($messages.ContainsKey($Code)){$messages[$Code]}else{'処理を完了できませんでした。設定・権限・ローカル実行記録を確認してください。'}
[void][Windows.Forms.MessageBox]::Show($text,'SOBAE WORKS バックアップ',[Windows.Forms.MessageBoxButtons]::OK,[Windows.Forms.MessageBoxIcon]::Information)
