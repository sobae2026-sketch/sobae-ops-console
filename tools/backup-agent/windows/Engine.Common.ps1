function Assert-AgentEngine([string]$EngineRoot,[string]$ManifestSha256){
 $root=Assert-PackPath $EngineRoot;$manifest=Join-Path $root 'OPS_MANIFEST.sha256'
 if($ManifestSha256-cnotmatch '^[0-9a-f]{64}$'-or (Get-PackFileHash $manifest)-cne $ManifestSha256){throw 'AGENT_ENGINE_CHANGED'}
 $lines=@([IO.File]::ReadAllLines($manifest)|Where-Object{$_})
 if($lines.Count-ne 18){throw 'AGENT_ENGINE_CHANGED'}
 $seen=@{}
 foreach($line in $lines){
  if($line-cnotmatch '^([0-9a-f]{64})  ([a-zA-Z0-9_./-]+)$'){throw 'AGENT_ENGINE_CHANGED'}
  $want=$Matches[1];$relative=$Matches[2]
  if($seen.ContainsKey($relative)-or @($relative.Split('/')|Where-Object{$_-eq '..'-or $_-eq '.'-or -not $_}).Count){throw 'AGENT_ENGINE_CHANGED'}
  $seen[$relative]=$true;$file=Assert-PackPath (Join-Path $root $relative)
  if(-not $file.StartsWith($root+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)-or (Get-PackFileHash $file)-cne $want){throw 'AGENT_ENGINE_CHANGED'}
 }
 return $root
}
function Write-AgentJsonNew([string]$Path,$Value){
 $full=Assert-PackPath $Path;$bytes=[Text.UTF8Encoding]::new($false).GetBytes(($Value|ConvertTo-Json -Depth 12 -Compress))
 # Publish a record only after it is completely written. An interrupted write leaves an ignored .pending file.
 $pending=Join-Path ([IO.Path]::GetDirectoryName($full)) ('.pending-'+[guid]::NewGuid().ToString('N')+'.tmp')
 $stream=[IO.File]::Open($pending,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
 try{Write-AgentBytes $stream $bytes;$stream.Flush($true)}finally{$stream.Dispose()}
 [IO.File]::Move($pending,$full)
}
function Write-AgentBytes($Stream,[byte[]]$Bytes){$Stream.Write($Bytes,0,$Bytes.Length)}
function Read-AgentJson([string]$Path){return (Get-Content -LiteralPath (Assert-PackPath $Path) -Raw -Encoding UTF8|ConvertFrom-Json)}

function Write-AgentDiagnostic([string]$ResultPath,[string]$Phase,[string]$Code){
 try{
  $directory=Assert-PackPath ([IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($ResultPath)))
  $diagnostic=$null
  $value=Get-Variable -Name LastRoutineDiagnostic -Scope Script -ErrorAction SilentlyContinue
  if($value){$diagnostic=$value.Value}
  Write-AgentJsonNew (Join-Path $directory ('native-failure-'+[guid]::NewGuid().ToString('N')+'.json')) ([ordered]@{ok=$false;phase=$Phase;code=$Code;legacy_diagnostic_directory=$diagnostic;observed_at=(Get-Date).ToUniversalTime().ToString('o')})
 }catch{}
}
