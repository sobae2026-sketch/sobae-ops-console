param(
 [ValidateSet('preflight','capture','verify-files')][string]$Command='preflight',
 [string]$TargetRecord,[string]$CaFile,[string]$FreezeRecord,[string]$ReviewedCommit,
 [string]$Directory,[string]$ExpectedManifest
)
$ErrorActionPreference='Stop'
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
$plainPassword=$null;$securePassword=$null;$exitCode=1;$urlSet=$false
try {
 if($env:NODE_OPTIONS -or $env:NODE_TLS_REJECT_UNAUTHORIZED -eq '0' -or @(Get-ChildItem Env: | Where-Object { $_.Name -like 'GIT_*' }).Count -ne 0){throw 'UNSAFE_ENVIRONMENT'}
 $node='C:\Program Files\nodejs\node.exe'
 $cli=Join-Path $PSScriptRoot 'src\cli.ts'
 $loaderPath=Join-Path $PSScriptRoot 'node_modules\tsx\dist\loader.mjs'
 $loader=([Uri]::new([IO.Path]::GetFullPath($loaderPath))).AbsoluteUri
 if($Command -eq 'verify-files'){
  & $node --import $loader $cli verify-files "--directory=$Directory" "--expected-manifest=$ExpectedManifest"
  $exitCode=$LASTEXITCODE
 }else{
  $common=@("--record=$TargetRecord","--ca=$CaFile","--freeze=$FreezeRecord")
  $preflightArgs=@($common)
  if($Command -eq 'capture'){$preflightArgs+="--commit=$ReviewedCommit"}
  & $node --import $loader $cli preflight @preflightArgs
  if($LASTEXITCODE -ne 0){throw 'PREFLIGHT_STOP'}
  if($Command -eq 'preflight'){$exitCode=0}
  else{
   if($ReviewedCommit -notmatch '^[a-f0-9]{40}$'){throw 'REVIEWED_COMMIT_REQUIRED'}
   if($env:CONSOLE_AUTH_CAPTURE_DATABASE_URL){throw 'CAPTURE_ENV_ALREADY_SET'}
   $record=Get-Content -Raw -LiteralPath $TargetRecord|ConvertFrom-Json
   $securePassword=Read-Host 'Console Auth PRODUCTION postgres RAW password (hidden)' -AsSecureString
   $plainPassword=[Net.NetworkCredential]::new('',$securePassword).Password
   $user=if($record.endpoint.EndsWith('.pooler.supabase.com')){'postgres.'+$record.project_ref}else{'postgres'}
   $env:CONSOLE_AUTH_CAPTURE_DATABASE_URL='postgresql://'+$user+':'+[Uri]::EscapeDataString($plainPassword)+'@'+$record.endpoint+':5432/postgres?sslmode=verify-full'
   $urlSet=$true
   $plainPassword=$null
   & $node --import $loader $cli capture @common "--commit=$ReviewedCommit"
   $exitCode=$LASTEXITCODE
  }
 }
}catch{
 [Console]::WriteLine('{"ok":false,"code":"CAPTURE_WRAPPER_STOP","db_writes":false}')
 $exitCode=1
}finally{
 if($securePassword){$securePassword.Dispose()}
 $plainPassword=$null
 if($urlSet){Remove-Item Env:CONSOLE_AUTH_CAPTURE_DATABASE_URL -ErrorAction SilentlyContinue}
}
exit $exitCode
