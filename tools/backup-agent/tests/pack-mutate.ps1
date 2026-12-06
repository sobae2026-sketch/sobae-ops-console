param([string]$Source,[string]$Destination,[string]$Mutation)
$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.IO.Compression
[IO.File]::Copy($Source,$Destination,$false)
$stream=[IO.File]::Open($Destination,[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
try{
 $zip=[IO.Compression.ZipArchive]::new($stream,[IO.Compression.ZipArchiveMode]::Update,$true)
 try{
  function Put([string]$Name,[string]$Value){$entry=$zip.CreateEntry($Name);$writer=[IO.StreamWriter]::new($entry.Open(),[Text.UTF8Encoding]::new($false));try{$writer.Write($Value)}finally{$writer.Dispose()}}
  if($Mutation-eq 'missing'){$zip.GetEntry('backup.dump').Delete()}
  elseif($Mutation-eq 'extra'){Put 'unexpected.txt' 'synthetic'}
  elseif($Mutation-eq 'duplicate'){Put 'backup.dump' 'synthetic'}
  elseif($Mutation-eq 'traversal'){$zip.GetEntry('backup.dump').Delete();Put '../backup.dump' 'synthetic'}
  elseif($Mutation-eq 'absolute'){$zip.GetEntry('backup.dump').Delete();Put 'C:/backup.dump' 'synthetic'}
  elseif($Mutation-eq 'link'){$zip.GetEntry('backup.dump').ExternalAttributes=-1577123840}
  elseif($Mutation-eq 'content'){$zip.GetEntry('backup.dump').Delete();Put 'backup.dump' 'changed fixture'}
  elseif($Mutation-eq 'bomb'){$zip.GetEntry('backup.dump').Delete();Put 'backup.dump' ('0'*1000000)}
  elseif($Mutation-eq 'manifest_invalid'){$zip.GetEntry('manifest.json').Delete();Put 'manifest.json' '{invalid'}
  elseif($Mutation-eq 'manifest_source'){$reader=[IO.StreamReader]::new($zip.GetEntry('manifest.json').Open());try{$m=$reader.ReadToEnd()|ConvertFrom-Json}finally{$reader.Dispose()};$m.source_manifest_sha256='0'*64;$zip.GetEntry('manifest.json').Delete();Put 'manifest.json' ($m|ConvertTo-Json -Depth 8 -Compress)}
  elseif($Mutation-eq 'manifest_size'){$reader=[IO.StreamReader]::new($zip.GetEntry('manifest.json').Open());try{$m=$reader.ReadToEnd()|ConvertFrom-Json}finally{$reader.Dispose()};$m.files[0].bytes=$m.files[0].bytes+1;$zip.GetEntry('manifest.json').Delete();Put 'manifest.json' ($m|ConvertTo-Json -Depth 8 -Compress)}
  else{throw 'UNKNOWN_TEST_MUTATION'}
 }finally{$zip.Dispose()}
}finally{$stream.Dispose()}
