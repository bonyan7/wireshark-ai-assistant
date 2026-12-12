#requires -Version 5.1
<#
.SYNOPSIS
    Remove the Wireshark AI Assistant plugin.

.PARAMETER Purge
    Also delete %APPDATA%\Wireshark\ai_assistant (config, DPAPI keys, key
    state, history, jobs).  Without -Purge the configuration is kept for a
    future reinstall.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\uninstall.ps1

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\uninstall.ps1 -Purge -Force
#>
[CmdletBinding()]
param(
    [switch]$Purge,
    [switch]$Force
)

$ErrorActionPreference = "Stop"
$DataDir = Join-Path $env:APPDATA "Wireshark\ai_assistant"
$PluginsRoot = Join-Path $env:APPDATA "Wireshark\plugins"

Write-Host "Wireshark AI Assistant - uninstall" -ForegroundColor Cyan
Write-Host ""

$removed = 0
if (Test-Path -LiteralPath $PluginsRoot) {
    $files = Get-ChildItem -LiteralPath $PluginsRoot -Recurse -File -Filter "ai_assistant.lua" -ErrorAction SilentlyContinue
    foreach ($file in $files) {
        Remove-Item -LiteralPath $file.FullName -Force
        Write-Host "Removed plugin: $($file.FullName)"
        $removed++
    }
}

if ($removed -eq 0) {
    Write-Host "No ai_assistant.lua plugin file was found under $PluginsRoot."
}

if ($Purge) {
    if (-not $Force) {
        $answer = Read-Host "Delete the assistant data directory and saved API key? (Y/N)"
        if ($answer -notmatch '^(y|yes)$') {
            Write-Host "Kept $DataDir"
            exit 0
        }
    }
    if (Test-Path -LiteralPath $DataDir) {
        Remove-Item -LiteralPath $DataDir -Recurse -Force
        Write-Host "Removed data directory: $DataDir"
    }
} else {
    Write-Host "Kept configuration and history in: $DataDir"
    Write-Host "Run this script with -Purge to delete them."
}

Write-Host ""
Write-Host "Restart Wireshark to unload the plugin."
Write-Host ""
Write-Host "Note: this script does not remove unrelated older files such as"
Write-Host "wireshark_ai_chat.lua or ai_bridge.py if they exist in your plugins folder." -ForegroundColor DarkGray
