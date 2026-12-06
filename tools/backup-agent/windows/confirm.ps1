param([string]$JobId,[switch]$AllowPlaintextException)
$ErrorActionPreference='Stop'
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
try{
 Add-Type -AssemblyName System.Windows.Forms
 $form=New-Object Windows.Forms.Form;$form.Text='SOBAE WORKS バックアップ開始';$form.Width=700;$form.Height=290;$form.StartPosition='CenterScreen';$form.TopMost=$true
 $label=New-Object Windows.Forms.Label
 $label.Text='本番・全事業所のDBを、このPCの設定済みDへ取得します。'+[Environment]::NewLine+'取得ファイルとDB接続情報はConsoleへ送信しません。'+[Environment]::NewLine+'ジョブ: '+$JobId
 $label.Left=20;$label.Top=20;$label.Width=650;$label.Height=90
 $check=New-Object Windows.Forms.CheckBox;$check.Text='今回、確認済みDへの平文取得の暫定運用を選択する';$check.Left=20;$check.Top=120;$check.Width=650;$check.Enabled=[bool]$AllowPlaintextException
 $ok=New-Object Windows.Forms.Button;$ok.Text='取得を開始';$ok.Left=430;$ok.Top=180;$ok.Width=100;$ok.DialogResult=[Windows.Forms.DialogResult]::OK
 $cancel=New-Object Windows.Forms.Button;$cancel.Text='中止';$cancel.Left=550;$cancel.Top=180;$cancel.DialogResult=[Windows.Forms.DialogResult]::Cancel
 $form.Controls.AddRange(@($label,$check,$ok,$cancel));$form.CancelButton=$cancel
 try{if($form.ShowDialog()-ne [Windows.Forms.DialogResult]::OK){throw 'OPERATOR_CANCELLED'};[Console]::WriteLine((@{ok=$true;accept_plaintext=[bool]$check.Checked}|ConvertTo-Json -Compress))}finally{$form.Dispose()}
}catch{[Console]::WriteLine('{"ok":false,"code":"OPERATOR_CANCELLED"}');exit 2}
