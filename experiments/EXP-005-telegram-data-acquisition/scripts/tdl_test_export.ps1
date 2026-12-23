<#
  One-time test export of a Telegram chat through the locally installed tdl.

  Examples:
    .\tdl_test_export.ps1
    .\tdl_test_export.ps1 -LoginMode qr
    .\tdl_test_export.ps1 -Chat '@example_channel' -SkipLogin
#>
[CmdletBinding()]
param(
    [string]$Chat,
    [ValidateSet('desktop', 'qr', 'code')]
    [string]$LoginMode = 'qr',
    [ValidatePattern('^[a-zA-Z0-9_-]+$')]
    [string]$Namespace = 'test-export',
    [switch]$Check,
    [switch]$LoginOnly,
    [switch]$SkipLogin
)

$ErrorActionPreference = 'Stop'

$projectRoot = Split-Path -Parent $PSScriptRoot
$dataRoot = Join-Path $projectRoot '.local'
if ($env:TG_DATA_DIR) {
    if (-not [IO.Path]::IsPathRooted($env:TG_DATA_DIR)) { throw 'TG_DATA_DIR must be an absolute path.' }
    $dataRoot = [IO.Path]::GetFullPath($env:TG_DATA_DIR)
}
$tdl = Join-Path $dataRoot 'runtime\tdl\bin\tdl.exe'
$profileDirectory = switch -CaseSensitive ($Namespace) {
    'browser-ui' { 'browser' }
    'default' { 'bulk' }
    default { 'cli' }
}
$storagePath = Join-Path (Join-Path $dataRoot 'sessions') $profileDirectory
$exportRoot = Join-Path $dataRoot 'tg_chats'
if ($LoginOnly -and $SkipLogin) { throw 'Use only one login mode.' }
if ($Check) {
    & $tdl version
    if ($LASTEXITCODE -ne 0) { throw 'tdl version failed' }
    $help = & $tdl chat export --help
    if ($LASTEXITCODE -ne 0 -or -not ($help -match '--with-content') -or -not ($help -match '--all')) {
        throw 'Required export flags missing'
    }
    Write-Output "Offline check OK. Profile: $profileDirectory"
    return
}

if (-not (Test-Path -LiteralPath $tdl)) {
    throw "tdl was not found at ${tdl}. Reinstall the portable binary in runtime\\tdl\\bin."
}

New-Item -ItemType Directory -Force -Path $storagePath, $exportRoot | Out-Null

# Keep the first test conservative.
$tdlArgs = @(
    '--storage', "type=bolt,path=$storagePath",
    '--ns', $Namespace,
    '--limit', '1',
    '--threads', '1',
    '--delay', '1s'
)

function Invoke-Tdl {
    param([Parameter(ValueFromRemainingArguments = $true)][string[]]$Arguments)

    & $tdl @tdlArgs @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "tdl exited with code $LASTEXITCODE."
    }
}

if (-not $SkipLogin) {
    Write-Host "Telegram login (mode: $LoginMode; session: $Namespace). Do not share codes or passwords in chat."
    if ($LoginMode -eq 'desktop') {
        Write-Host 'If Telegram Desktop uses a local passcode, cancel and rerun with -LoginMode qr.'
    }
    Invoke-Tdl login '--type' $LoginMode
}

if ($LoginOnly) { return }

Write-Host "`nAvailable chats:"
Invoke-Tdl chat ls '-o' 'json'

if ([string]::IsNullOrWhiteSpace($Chat)) {
    $Chat = Read-Host "`nEnter the test chat's @username, ID, or public link"
}

if ([string]::IsNullOrWhiteSpace($Chat)) {
    throw 'No chat was supplied. Nothing was exported.'
}

$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$outputFolder = Join-Path $exportRoot "_tdl_test__$stamp"
$outputFile = Join-Path $outputFolder 'tdl-export.json'
New-Item -ItemType Directory -Path $outputFolder | Out-Null

Write-Host "`nExporting to: $outputFile"
Invoke-Tdl chat export '--chat' $Chat '--all' '--with-content' '--output' $outputFile

if (-not (Test-Path -LiteralPath $outputFile)) {
    throw 'tdl finished without creating an export file.'
}

Write-Host "`nDone: $outputFile"
