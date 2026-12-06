$ErrorActionPreference='Stop'
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
Import-Module (Join-Path $PSScriptRoot 'Dialogs.psm1') -Force -DisableNameChecking
try{
 $ticket=Show-AgentSecret 'SOBAE WORKS PC登録' 'Consoleで発行した5分間有効の登録コードを入力してください。'
 if($ticket-cnotmatch '^[0-9a-f]{64}$'){throw 'INVALID_TICKET'}
 [Console]::WriteLine((@{ticket=$ticket}|ConvertTo-Json -Compress))
}catch{exit 1}
