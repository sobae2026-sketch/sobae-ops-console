param([ValidateSet('plan','restore')][string]$Command,[string]$Bundle,[string]$ExpectedManifest,[string]$RunRecord,[string]$ExpectedRunRecord)
$ErrorActionPreference='Stop'
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
try{
 $node='C:\Program Files\nodejs\node.exe'
 $loader=([Uri]::new([IO.Path]::GetFullPath((Join-Path $PSScriptRoot 'node_modules\tsx\dist\loader.mjs')))).AbsoluteUri
 $cli=Join-Path $PSScriptRoot 'src\cli.ts'
 $cliArguments=@($Command)
 if($Command -eq 'plan'){$cliArguments+=@("--bundle=$Bundle","--expected-manifest=$ExpectedManifest")}else{$cliArguments+=@("--run-record=$RunRecord","--expected-run-record=$ExpectedRunRecord")}
 & $node --import $loader $cli @cliArguments
 exit $LASTEXITCODE
}catch{
 [Console]::WriteLine('{"ok":false,"code":"RESTORE_WRAPPER_STOP","production_db_connected":false,"production_db_writes":false}')
 exit 1
}
