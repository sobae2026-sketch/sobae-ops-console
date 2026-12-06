Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
function Show-AgentSecret([string]$Title,[string]$Caption){
 $form=New-Object Windows.Forms.Form
 $form.Text=$Title;$form.Width=740;$form.Height=220;$form.StartPosition='CenterScreen';$form.TopMost=$true
 $label=New-Object Windows.Forms.Label;$label.Text=$Caption;$label.Left=20;$label.Top=20;$label.Width=680;$label.Height=60
 $inputBox=New-Object Windows.Forms.TextBox;$inputBox.Left=20;$inputBox.Top=85;$inputBox.Width=680;$inputBox.UseSystemPasswordChar=$true
 $ok=New-Object Windows.Forms.Button;$ok.Text='続ける';$ok.Left=480;$ok.Top=125;$ok.DialogResult=[Windows.Forms.DialogResult]::OK
 $cancel=New-Object Windows.Forms.Button;$cancel.Text='中止';$cancel.Left=590;$cancel.Top=125;$cancel.DialogResult=[Windows.Forms.DialogResult]::Cancel
 $form.Controls.AddRange(@($label,$inputBox,$ok,$cancel));$form.AcceptButton=$ok;$form.CancelButton=$cancel
 try{
  if($form.ShowDialog()-ne [Windows.Forms.DialogResult]::OK){throw 'OPERATOR_CANCELLED'}
  $value=$inputBox.Text;$inputBox.Clear();return $value
 }finally{$form.Dispose()}
}
function Confirm-AgentStep([string]$Text,[string]$Step='confirm'){
 $choice=[Windows.Forms.MessageBox]::Show($Text,'SOBAE WORKS バックアップ',[Windows.Forms.MessageBoxButtons]::OKCancel,[Windows.Forms.MessageBoxIcon]::Information,[Windows.Forms.MessageBoxDefaultButton]::Button2)
 if($choice-ne [Windows.Forms.DialogResult]::OK){throw 'OPERATOR_CANCELLED'}
}
function Select-AgentVaultResume {
 $text='保管の途中から再開します。'+[Environment]::NewLine+'はい: 今の世代コピーから取り出しを続ける。'+[Environment]::NewLine+'いいえ: 元の保管庫へ添付・保存し直し、新しい世代コピーを作る（古い世代は保持）。'+[Environment]::NewLine+'キャンセル: 何も進めず終了。'
 $choice=[Windows.Forms.MessageBox]::Show($text,'SOBAE WORKS 保管の再開',[Windows.Forms.MessageBoxButtons]::YesNoCancel,[Windows.Forms.MessageBoxIcon]::Question,[Windows.Forms.MessageBoxDefaultButton]::Button3)
 if($choice-eq [Windows.Forms.DialogResult]::Yes){return 'existing'}
 if($choice-eq [Windows.Forms.DialogResult]::No){return 'new'}
 throw 'OPERATOR_CANCELLED'
}
function Confirm-AgentWorkCleanup([string]$Code,[string]$Text){
 $body=$Text+[Environment]::NewLine+[Environment]::NewLine+'診断コード: '+$Code+[Environment]::NewLine+'はい: 今回の作業用コピーを整理して再取り出しする。'+[Environment]::NewLine+'いいえ: 何も削除せず、未完了のまま終了する。'
 return ([Windows.Forms.MessageBox]::Show($body,'SOBAE WORKS 作業用コピーの整理',[Windows.Forms.MessageBoxButtons]::YesNo,[Windows.Forms.MessageBoxIcon]::Warning,[Windows.Forms.MessageBoxDefaultButton]::Button2)-eq [Windows.Forms.DialogResult]::Yes)
}
function Show-AgentWorkStop([string]$Code,[string]$Text){
 [void][Windows.Forms.MessageBox]::Show(($Text+[Environment]::NewLine+[Environment]::NewLine+'診断コード: '+$Code),'SOBAE WORKS 保管を停止',[Windows.Forms.MessageBoxButtons]::OK,[Windows.Forms.MessageBoxIcon]::Warning)
}
Export-ModuleMember -Function Show-AgentSecret,Confirm-AgentStep,Select-AgentVaultResume,Confirm-AgentWorkCleanup,Show-AgentWorkStop
