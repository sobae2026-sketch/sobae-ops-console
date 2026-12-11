param([string]$ConfigPath,[string]$ReviewedCommit,[switch]$Run)
$ErrorActionPreference='Stop'
if(-not $Run){
 # 既定は点検のみ。ファイル・レジストリ・接続は一切変更しない。
 Write-Host 'レビュー済みcommitと設定で、本人が-Runを指定したときだけPCへ導入します。現在は変更しません。'
 $probe=Get-Command node.exe -ErrorAction SilentlyContinue
 if(-not $probe){Write-Host 'NODE_24_REQUIRED';return}
 $arguments=@(Join-Path $PSScriptRoot '..\src\preflight.mjs')
 if($ConfigPath){$arguments+=$ConfigPath}
 & $probe.Source @arguments
 return
}
# 呼出し元のPSModulePathに依存せず、このPowerShell本体の標準モジュールを使う。環境変数は変更しない。
if($PSVersionTable.PSEdition-cne 'Desktop'){throw 'WINDOWS_POWERSHELL_51_REQUIRED'}
foreach($module in 'Microsoft.PowerShell.Utility','Microsoft.PowerShell.Management','Microsoft.PowerShell.Security'){
 Import-Module (Join-Path $PSHOME ('Modules\'+$module)) -ErrorAction Stop
}
if($ReviewedCommit-cnotmatch '^[0-9a-f]{40}$'){throw 'REVIEWED_COMMIT_REQUIRED'}
$repository=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..\..'))
$head=(& git.exe -C $repository rev-parse HEAD).Trim()
if($LASTEXITCODE-ne 0-or $head-cne $ReviewedCommit){throw 'REVIEWED_COMMIT_MISMATCH'}
$dirty=@(& git.exe -C $repository status --porcelain --untracked-files=all)
if($LASTEXITCODE-ne 0-or $dirty.Count){throw 'CLEAN_REVIEWED_SOURCE_REQUIRED'}
$inputConfig=Get-Content -LiteralPath $ConfigPath -Raw -Encoding UTF8|ConvertFrom-Json
if($inputConfig.enabled-isnot [bool]-or $inputConfig.enabled-ne $true){throw 'ENABLED_CONFIGURATION_REQUIRED'}
$node=(Get-Command node.exe).Source
if((& $node --version)-notmatch '^v24\.'){throw 'NODE_24_REQUIRED'}
& $node (Join-Path $PSScriptRoot '..\src\agent.mjs') --validate-config $ConfigPath
if($LASTEXITCODE-ne 0){throw 'AGENT_CONFIGURATION_REJECTED'}
$root=Join-Path $env:LOCALAPPDATA 'SobaeWorks\BackupAgent'
$registry='HKCU:\Software\Classes\sobae-backup'
if(Test-Path -LiteralPath $root){
 # 途中で止まった導入は上書きも削除もしない。扱いはREADMEの「導入が途中で止まった場合」。URI登録は最後の工程。
 if(-not((Test-Path -LiteralPath (Join-Path $root 'installation.json'))-and(Test-Path -LiteralPath ($registry+'\shell\open\command')))){throw 'AGENT_INSTALLATION_INCOMPLETE'}
 throw 'AGENT_INSTALLATION_ALREADY_EXISTS'
}
if(Test-Path -LiteralPath $registry){throw 'PROTOCOL_ALREADY_REGISTERED'}
# 何かを作る前に、実際の起動経路(Node→Windows PowerShell)でモジュールと固定エンジンを点検する。
& $node (Join-Path $PSScriptRoot '..\src\preflight.mjs') $ConfigPath
if($LASTEXITCODE-ne 0){throw 'AGENT_PREFLIGHT_FAILED'}
[void][IO.Directory]::CreateDirectory($root)
$acl=New-Object Security.AccessControl.DirectorySecurity
$acl.SetAccessRuleProtection($true,$false)
$user=[Security.Principal.WindowsIdentity]::GetCurrent().User
foreach($sid in @($user,[Security.Principal.SecurityIdentifier]::new('S-1-5-18'))){
 $rule=[Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow')
 $acl.AddAccessRule($rule)
}
Set-Acl -LiteralPath $root -AclObject $acl
$release=Join-Path $root ('release-'+$ReviewedCommit.Substring(0,12))
$source=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$files=@()
foreach($folder in @('src','windows')){
 $dest=Join-Path $release $folder;[void][IO.Directory]::CreateDirectory($dest)
 foreach($file in (Get-ChildItem -LiteralPath (Join-Path $source $folder) -File)){
  if(($file.Attributes-band [IO.FileAttributes]::ReparsePoint)-ne 0){throw 'AGENT_SOURCE_LINK_REJECTED'}
  $target=Join-Path $dest $file.Name;Copy-Item -LiteralPath $file.FullName -Destination $target -ErrorAction Stop
  $files+=[ordered]@{name=$folder+'/'+$file.Name;sha256=(Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash.ToLowerInvariant()}
 }
}
$manifest=Join-Path $release 'release.json'
[IO.File]::WriteAllText($manifest,(@{commit=$ReviewedCommit;files=$files}|ConvertTo-Json -Depth 5),[Text.UTF8Encoding]::new($false))
Copy-Item -LiteralPath $ConfigPath -Destination (Join-Path $root 'agent.config.json')
$install=[ordered]@{release_root=$release;manifest_sha256=(Get-FileHash -LiteralPath $manifest -Algorithm SHA256).Hash.ToLowerInvariant();reviewed_commit=$ReviewedCommit}
[IO.File]::WriteAllText((Join-Path $root 'installation.json'),($install|ConvertTo-Json),[Text.UTF8Encoding]::new($false))
$agent=Join-Path $release 'src\agent.mjs'
[void](New-Item -Path $registry)
Set-Item -Path $registry -Value 'SOBAE Backup Agent'
[void](New-ItemProperty -Path $registry -Name 'URL Protocol' -Value '')
[void](New-Item -Path ($registry+'\shell\open\command') -Force)
Set-Item -Path ($registry+'\shell\open\command') -Value ('"'+$node+'" "'+$agent+'" --open "%1"')
$shell=New-Object -ComObject WScript.Shell
$shortcut=$shell.CreateShortcut((Join-Path $root 'Register PC.lnk'))
$shortcut.TargetPath=$node;$shortcut.Arguments='"'+$agent+'" --enroll';$shortcut.WindowStyle=7;$shortcut.Save()
Write-Host ('導入先: '+$root)
Write-Host 'Register PC.lnkを開き、Consoleが発行する5分間有効のコードで登録してください。'
