# Working-copy inspection and cleanup. Only pack-export and export-check inside the validated capture run.
# Originals, the derived pack, vaults, vault generations and existing records are never targets. No recursive deletion.
if(-not ('SobaeWorkFile' -as [type])){
Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;
public static class SobaeWorkFile {
 [StructLayout(LayoutKind.Sequential)] public struct Info {
  public uint Attributes; public System.Runtime.InteropServices.ComTypes.FILETIME Created, Accessed, Written;
  public uint Volume, SizeHigh, SizeLow, Links, IndexHigh, IndexLow; }
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern SafeFileHandle CreateFileW(string path,uint access,uint share,IntPtr security,uint disposition,uint flags,IntPtr template);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetFileInformationByHandle(SafeFileHandle handle,out Info info);
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern uint GetFinalPathNameByHandleW(SafeFileHandle handle,StringBuilder path,uint size,uint flags);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool SetFileInformationByHandle(SafeFileHandle handle,int infoClass,ref byte delete,uint size);
 // Read sharing only: nobody can write, rename or replace the object while it is held. Reparse points are not followed.
 public static SafeFileHandle Open(string path,bool forDelete){
  uint access=0x80000000u|(forDelete?0x00010000u:0u);
  SafeFileHandle handle=CreateFileW(path,access,1u,IntPtr.Zero,3u,0x00200000u|0x02000000u,IntPtr.Zero);
  if(handle.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
  return handle; }
 // Used only to resolve the run directory's final path; Explorer may keep its own handle on it.
 public static SafeFileHandle OpenDirectory(string path){
  SafeFileHandle handle=CreateFileW(path,0x00000080u,7u,IntPtr.Zero,3u,0x02000000u,IntPtr.Zero);
  if(handle.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
  return handle; }
 public static Info Describe(SafeFileHandle handle){ Info info; if(!GetFileInformationByHandle(handle,out info)) throw new Win32Exception(Marshal.GetLastWin32Error()); return info; }
 public static string FinalPath(SafeFileHandle handle){ StringBuilder text=new StringBuilder(32768); uint n=GetFinalPathNameByHandleW(handle,text,32768u,0u); if(n==0||n>=32768) throw new Win32Exception(Marshal.GetLastWin32Error()); return text.ToString(); }
 public static void MarkForDeletion(SafeFileHandle handle){ byte delete=1; if(!SetFileInformationByHandle(handle,4,ref delete,1u)) throw new Win32Exception(Marshal.GetLastWin32Error()); }
}
'@
}
function Assert-AgentKeePassClosed{if(@(Get-Process -Name 'KeePassXC' -ErrorAction SilentlyContinue).Count){throw 'CLOSE_KEEPASSXC_BEFORE_COPY'}}
function Test-AgentWorkRelative([string]$Relative,$State){
 if($Relative-ceq 'pack-export/backup.sobae-backup'){return $true}
 if($Relative-cnotmatch '^export-check/([^/\\]+?)(\.sobae-partial-[0-9a-f]{32})?$'){return $false}
 $name=$Matches[1];return (@($State.manifest.files|Where-Object name -ceq $name).Count-eq 1)
}
function Get-AgentFinalPath([string]$Path){
 $handle=[SobaeWorkFile]::OpenDirectory($Path);try{return [SobaeWorkFile]::FinalPath($handle)}finally{$handle.Dispose()}
}
# Returns an observation taken from one held handle, or $null when the object is not a plain single-link file at the expected place.
function Open-AgentWorkTarget($State,[string]$Relative,[switch]$ForDelete){
 if(-not(Test-AgentWorkRelative $Relative $State)){return $null}
 $full=Join-Path $State.run $Relative.Replace('/','\')
 $handle=[SobaeWorkFile]::Open($full,[bool]$ForDelete);$keep=$false;$stream=$null
 try{
  $info=[SobaeWorkFile]::Describe($handle)
  if(($info.Attributes-band 0x410)-ne 0-or $info.Links-ne 1){return $null}
  $expected=(Get-AgentFinalPath $State.run).TrimEnd('\')+'\'+$Relative.Replace('/','\')
  if([SobaeWorkFile]::FinalPath($handle)-ine $expected){return $null}
  $stream=[IO.FileStream]::new($handle,[IO.FileAccess]::Read)
  $hash=[Security.Cryptography.SHA256]::Create();try{$sha=[BitConverter]::ToString($hash.ComputeHash($stream)).Replace('-','').ToLowerInvariant()}finally{$hash.Dispose()}
  $keep=$true
  return [pscustomobject]@{relative=$Relative;full=$full;bytes=[long]$stream.Length;sha256=$sha;handle=$handle;stream=$stream}
 }finally{if(-not $keep){if($stream){$stream.Dispose()};$handle.Dispose()}}
}
function Close-AgentWorkTarget($Target){if($Target){$Target.stream.Dispose();$Target.handle.Dispose()}}
function Test-AgentPrefix([string]$Candidate,[long]$Length,[string]$Source){
 if(-not(Test-Path -LiteralPath $Source -PathType Leaf)-or $Length-ge (Get-Item -LiteralPath $Source).Length){return $false}
 $a=[IO.File]::Open($Candidate,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
 try{
  $b=[IO.File]::Open((Assert-PackPath $Source),[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
  try{
   $x=New-Object byte[] 65536;$y=New-Object byte[] 65536
   while(($n=$a.Read($x,0,$x.Length))-gt 0){
    $got=0;while($got-lt $n){$m=$b.Read($y,$got,$n-$got);if($m-le 0){return $false};$got+=$m}
    for($i=0;$i-lt $n;$i++){if($x[$i]-ne $y[$i]){return $false}}
   }
   return $true
  }finally{$b.Dispose()}
 }finally{$a.Dispose()}
}
# Only reads the other pack's manifest to explain the cause. It is never used as an expected value.
function Test-AgentOtherSetPack([string]$Path,[string]$ManifestSha){
 try{
  Add-Type -AssemblyName System.IO.Compression
  $file=[IO.File]::Open($Path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
  try{
   $zip=[IO.Compression.ZipArchive]::new($file,[IO.Compression.ZipArchiveMode]::Read,$true)
   try{
    $entry=$zip.GetEntry('manifest.json');if($null-eq $entry-or $entry.Length-gt 65536){return $false}
    $reader=[IO.StreamReader]::new($entry.Open(),[Text.UTF8Encoding]::new($false,$true))
    try{$buffer=New-Object char[] 65537;$count=$reader.ReadBlock($buffer,0,$buffer.Length);if($count-gt 65536){return $false};$value=[string]::new($buffer,0,$count)|ConvertFrom-Json}finally{$reader.Dispose()}
    return ($value.kind-ceq 'SOB_AE_DB_PACK_V1'-and $value.source_manifest_sha256-is [string]-and $value.source_manifest_sha256-cmatch '^[0-9a-f]{64}$'-and $value.source_manifest_sha256-cne $ManifestSha)
   }finally{$zip.Dispose()}
  }finally{$file.Dispose()}
 }catch{return $false}
}
function Get-AgentWorkReport($State,[string]$PackHash,[string]$DerivedPack){
 [void](Assert-CaptureRun $State.run)
 $items=@();$blocked=@()
 foreach($folder in @('pack-export','export-check')){
  $directory=Join-Path $State.run $folder
  if(-not(Test-Path -LiteralPath $directory)){continue}
  $self=Get-Item -LiteralPath $directory -Force
  if(-not $self.PSIsContainer-or ($self.Attributes-band [IO.FileAttributes]::ReparsePoint)-ne 0){$blocked+=$folder;continue}
  foreach($item in @(Get-ChildItem -LiteralPath $directory -Force)){
   $relative=$folder+'/'+$item.Name
   if($item.PSIsContainer-or ($item.Attributes-band [IO.FileAttributes]::ReparsePoint)-ne 0-or -not(Test-AgentWorkRelative $relative $State)){$blocked+=$relative;continue}
   $target=Open-AgentWorkTarget $State $relative
   if($null-eq $target){$blocked+=$relative;continue}
   try{$bytes=$target.bytes;$sha=$target.sha256}finally{Close-AgentWorkTarget $target}
   if($folder-ceq 'pack-export'){
    $class=if($sha-ceq $PackHash){'match'}elseif($bytes-eq 0-or (Test-AgentPrefix $item.FullName $bytes $DerivedPack)){'incomplete'}elseif(Test-AgentOtherSetPack $item.FullName $State.manifest_sha256){'other_set'}else{'different'}
   }elseif($item.Name-clike '*.sobae-partial-*'){$class='incomplete'}
   else{
    $row=@($State.manifest.files|Where-Object name -ceq $item.Name)[0]
    $class=if($bytes-eq $row.bytes-and $sha-ceq $row.sha256){'match'}elseif($bytes-eq 0-or (Test-AgentPrefix $item.FullName $bytes ([string]$row.source_path))){'incomplete'}else{'different'}
   }
   $items+=[pscustomobject]@{relative=$relative;bytes=[long]$bytes;observed_sha256=$sha;classification=$class}
  }
 }
 $bad=@($items|Where-Object{$_.classification-cne 'match'})
 $ready=(@($items|Where-Object{$_.relative-ceq 'pack-export/backup.sobae-backup'-and $_.classification-ceq 'match'}).Count-eq 1)
 return [pscustomobject]@{items=@($items);bad=$bad;blocked=@($blocked);pack_ready=$ready}
}
function Get-AgentWorkCode($Report){
 if(@($Report.bad|Where-Object{$_.classification-ceq 'other_set'}).Count){return 'EXPORT_PACK_OTHER_SET'}
 if(@($Report.bad|Where-Object{$_.classification-ceq 'different'}).Count){return 'EXPORT_COPY_MISMATCH'}
 if($Report.bad.Count){return 'EXPORT_COPY_INCOMPLETE'}
 return 'WORK_COPY_RESET_CANCELLED'
}
function Get-AgentWorkText($Report){
 $label=@{match='期待値と一致';incomplete='書込みが途中で切れたコピー';other_set='別の取得セットの同名パック';different='内容が期待値と違うコピー'}
 $lines=@('今回のジョブの作業用コピーに、そのまま使えないものがあるか、取り直しが選ばれました。','対象は次の作業用コピーだけです。元の9ファイル、派生パック、保管庫、世代コピー、記録は削除しません。','')
 foreach($item in $Report.items){$lines+=('- '+$item.relative+' : '+$label[$item.classification])}
 return ($lines-join [Environment]::NewLine)
}
function Stop-AgentUnknownWork($Report){
 Show-AgentWorkStop 'RETRY_EXPORTS_UNRECOGNIZED' ('作業用フォルダーに、名前・種類・場所を確認できない対象が'+$Report.blocked.Count+'件あります。何も削除せず停止します。担当者へ診断コードとローカル記録を渡してください。')
 throw 'RETRY_EXPORTS_UNRECOGNIZED'
}
function Get-AgentWorkCleanupState([string]$Root,$State,[string]$PackHash){
 $plans=@{};$results=@{}
 foreach($file in @(Get-ChildItem -LiteralPath $Root -File -Force)){
  if($file.Name-cmatch '^WORK_CLEANUP_PLAN_([0-9]{6})\.json$'){$plans[[int]$Matches[1]]=$file.FullName}
  elseif($file.Name-cmatch '^WORK_CLEANUP_([0-9]{6})\.json$'){$results[[int]$Matches[1]]=$file.FullName}
 }
 $previous=$null;$pending=$null
 for($i=1;$i-le $plans.Count;$i++){
  if(-not $plans.ContainsKey($i)){throw 'WORK_CLEANUP_STATE_INVALID'}
  $plan=Read-AgentJson $plans[$i]
  if($plan.kind-cne 'SOB_AE_WORK_CLEANUP_PLAN_V1'-or $plan.sequence-ne $i-or $plan.previous_result_sha256-cne $previous-or $plan.job_root-ine $Root-or $plan.run_directory-ine $State.run-or $plan.manifest_sha256-cne $State.manifest_sha256-or $plan.pack_sha256-cne $PackHash){throw 'WORK_CLEANUP_STATE_INVALID'}
  $rows=@($plan.items);if(-not $rows.Count-or @($rows.relative|Select-Object -Unique).Count-ne $rows.Count){throw 'WORK_CLEANUP_STATE_INVALID'}
  foreach($row in $rows){if(-not(Test-AgentWorkRelative ([string]$row.relative) $State)-or ($row.bytes-isnot [int]-and $row.bytes-isnot [long])-or $row.bytes-lt 0-or $row.observed_sha256-cnotmatch '^[0-9a-f]{64}$'){throw 'WORK_CLEANUP_STATE_INVALID'}}
  $hash=Get-PackFileHash $plans[$i]
  if($results.ContainsKey($i)){
   $result=Read-AgentJson $results[$i]
   if($result.kind-cne 'SOB_AE_WORK_CLEANUP_V1'-or $result.sequence-ne $i-or $result.plan_sha256-cne $hash-or $result.outcome-cnotin @('completed','superseded')){throw 'WORK_CLEANUP_STATE_INVALID'}
   $previous=Get-PackFileHash $results[$i]
  }else{
   if($i-ne $plans.Count){throw 'WORK_CLEANUP_STATE_INVALID'}
   $pending=[pscustomobject]@{sequence=$i;plan=$plan;path=$plans[$i];sha256=$hash}
  }
 }
 foreach($key in $results.Keys){if(-not $plans.ContainsKey($key)){throw 'WORK_CLEANUP_STATE_INVALID'}}
 return [pscustomobject]@{count=$plans.Count;previous_result_sha256=$previous;pending=$pending}
}
function Write-AgentWorkResult([string]$Root,$Pending,[string]$Outcome,[int]$Removed,[int]$Absent){
 Write-AgentJsonNew (Join-Path $Root ('WORK_CLEANUP_{0:D6}.json'-f $Pending.sequence)) ([ordered]@{kind='SOB_AE_WORK_CLEANUP_V1';sequence=$Pending.sequence;plan_sha256=$Pending.sha256;outcome=$Outcome;removed_in_final_attempt=$Removed;already_absent=$Absent;originals_removed=$false;derived_pack_removed=$false;vault_or_generation_removed=$false;recovery_verified=$false;at=(Get-Date).ToUniversalTime().ToString('o')})
}
function New-AgentWorkPlan([string]$Root,$State,[string]$PackHash,$Report){
 $work=Get-AgentWorkCleanupState $Root $State $PackHash
 if($work.pending){throw 'WORK_CLEANUP_STATE_INVALID'}
 $sequence=$work.count+1
 $plan=[ordered]@{kind='SOB_AE_WORK_CLEANUP_PLAN_V1';sequence=$sequence;previous_result_sha256=$work.previous_result_sha256;job_root=$Root;run_directory=$State.run;manifest_sha256=$State.manifest_sha256;pack_sha256=$PackHash;cause=(Get-AgentWorkCode $Report);items=@($Report.items|ForEach-Object{[ordered]@{relative=$_.relative;bytes=$_.bytes;observed_sha256=$_.observed_sha256;classification=$_.classification}});observed_values_are_not_expectations=$true;created_at=(Get-Date).ToUniversalTime().ToString('o')}
 Write-AgentJsonNew (Join-Path $Root ('WORK_CLEANUP_PLAN_{0:D6}.json'-f $sequence)) $plan
 return (Get-AgentWorkCleanupState $Root $State $PackHash).pending
}
# Deletion boundary: marks the already validated, still held object.
function Remove-AgentWorkTarget($Target){[SobaeWorkFile]::MarkForDeletion($Target.handle)}
function Invoke-AgentWorkPlan([string]$Root,$State,[string]$PackHash,$Pending){
 Assert-AgentKeePassClosed
 $held=@();$removed=@();$absent=@();$failure=$null
 try{
  [void](Assert-CaptureRun $State.run)
  # Validate every remaining target from a held handle before the first deletion.
  foreach($row in @($Pending.plan.items)){
   $full=Join-Path $State.run ([string]$row.relative).Replace('/','\')
   if(-not(Test-Path -LiteralPath $full)){$absent+=$row.relative;continue}
   $parent=Get-Item -LiteralPath ([IO.Path]::GetDirectoryName($full)) -Force
   if(($parent.Attributes-band [IO.FileAttributes]::ReparsePoint)-ne 0){throw 'WORK_CLEANUP_TARGET_CHANGED'}
   $target=Open-AgentWorkTarget $State $row.relative -ForDelete
   if($null-eq $target){throw 'WORK_CLEANUP_TARGET_CHANGED'}
   $held+=$target
   if($target.bytes-ne $row.bytes-or $target.sha256-cne $row.observed_sha256){throw 'WORK_CLEANUP_TARGET_CHANGED'}
  }
  foreach($target in $held){Remove-AgentWorkTarget $target;Close-AgentWorkTarget $target;$removed+=$target.relative}
 }catch{$failure=if([string]$_.Exception.Message-ceq 'WORK_CLEANUP_TARGET_CHANGED'){'WORK_CLEANUP_TARGET_CHANGED'}else{'WORK_CLEANUP_INCOMPLETE'}}
 finally{foreach($target in $held){Close-AgentWorkTarget $target}}
 $remaining=@()
 foreach($folder in @('pack-export','export-check')){$directory=Join-Path $State.run $folder;if(Test-Path -LiteralPath $directory){$remaining+=@(Get-ChildItem -LiteralPath $directory -Force|ForEach-Object{$folder+'/'+$_.Name})}}
 if(-not $failure-and $remaining.Count){$failure='WORK_CLEANUP_INCOMPLETE'}
 # A disconnected volume must not look like an emptied folder.
 if(-not $failure){try{[void](Assert-CaptureRun $State.run)}catch{$failure='WORK_CLEANUP_INCOMPLETE'}}
 Write-AgentJsonNew (Join-Path $Root ('WORK_CLEANUP_ATTEMPT_'+[guid]::NewGuid().ToString('N')+'.json')) ([ordered]@{sequence=$Pending.sequence;plan_sha256=$Pending.sha256;ok=($null-eq $failure);code=$failure;removed=@($removed);already_absent=@($absent);remaining=@($remaining);at=(Get-Date).ToUniversalTime().ToString('o')})
 if($failure){
  Show-AgentWorkStop $failure ('作業用コピーの整理は未完了です。残っている対象: '+$remaining.Count+'件。削除できなかった対象や計画後に変わった対象は残しています。同じジョブを再開してください。')
  throw $failure
 }
 Write-AgentWorkResult $Root $Pending 'completed' $removed.Count $absent.Count
}
function Reset-AgentWorkCopies([string]$Root,$State,[string]$PackHash,[string]$DerivedPack){
 Assert-AgentKeePassClosed
 $report=Get-AgentWorkReport $State $PackHash $DerivedPack
 if($report.blocked.Count){Stop-AgentUnknownWork $report}
 if(-not $report.items.Count){return}
 $code=Get-AgentWorkCode $report
 if((Confirm-AgentWorkCleanup $code (Get-AgentWorkText $report))-ne $true){throw $code}
 Invoke-AgentWorkPlan $Root $State $PackHash (New-AgentWorkPlan $Root $State $PackHash $report)
}
function Resume-AgentWorkCleanup([string]$Root,$State,[string]$PackHash,[string]$DerivedPack,$Work){
 Assert-AgentKeePassClosed
 $report=Get-AgentWorkReport $State $PackHash $DerivedPack
 if($report.blocked.Count){Stop-AgentUnknownWork $report}
 $planned=@{};foreach($row in @($Work.pending.plan.items)){$planned[[string]$row.relative]=$row}
 $changed=@($report.items|Where-Object{-not $planned.ContainsKey($_.relative)-or $planned[$_.relative].bytes-ne $_.bytes-or $planned[$_.relative].observed_sha256-cne $_.observed_sha256})
 if(-not $changed.Count){
  if($report.items.Count){
   if((Confirm-AgentWorkCleanup 'WORK_CLEANUP_INCOMPLETE' ('前回の整理が未完了です。残り'+$report.items.Count+'件を、同じ整理計画で削除します。'+[Environment]::NewLine+(Get-AgentWorkText $report)))-ne $true){throw 'WORK_CLEANUP_INCOMPLETE'}
  }
  Invoke-AgentWorkPlan $Root $State $PackHash $Work.pending
  return
 }
 # The old plan never deletes changed content. A separate confirmation closes it and observes the current copies again.
 if((Confirm-AgentWorkCleanup 'WORK_CLEANUP_TARGET_CHANGED' ('整理計画の作成後に、内容が変わった対象または増えた対象があります。前の計画では削除しません。現在の内容を改めて確認し、新しい計画を作ります。'+[Environment]::NewLine+(Get-AgentWorkText $report)))-ne $true){throw 'WORK_CLEANUP_TARGET_CHANGED'}
 Write-AgentWorkResult $Root $Work.pending 'superseded' 0 0
 Invoke-AgentWorkPlan $Root $State $PackHash (New-AgentWorkPlan $Root $State $PackHash $report)
}
