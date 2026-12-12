#requires -Version 5.1
<#
.SYNOPSIS
    Install the Wireshark AI Assistant for the current Windows user.

.DESCRIPTION
    * verifies Python and Wireshark/TShark
    * writes %APPDATA%\Wireshark\ai_assistant\config.json
    * stores one or more API keys with Windows DPAPI (never in config.json);
      if a key is rejected or out of quota, the assistant tries the next one
    * copies ai_assistant.lua into the personal Wireshark plugin directory
    * writes install.lua used by the plugin

    Restart Wireshark after running this script. Then use:
        Tools -> AI Assistant -> Ask...

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\setup.ps1

.EXAMPLE
    .\setup.ps1 -BaseUrl "https://api.deepseek.com/v1" -Model "deepseek-chat" -ApiKey "sk-..."

.EXAMPLE
    .\setup.ps1 -Reconfigure -ApiKey "PASTE_KEY_1;PASTE_KEY_2;PASTE_KEY_3"
#>
[CmdletBinding()]
param(
    [string]$BaseUrl = "",
    [string]$Model = "",
    [string]$ApiKey = "",
    [string]$Python = "",
    [string]$Tshark = "",
    [switch]$Reconfigure,
    [switch]$SkipPluginCopy,
    [switch]$SkipSelfTest
)

$ErrorActionPreference = "Stop"
try {
    [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
    $OutputEncoding = New-Object System.Text.UTF8Encoding($false)
} catch {
    # Older hosts may not allow changing the console encoding.
}
$AppName = "Wireshark AI Assistant"
$Root = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Definition }
$DataDir = Join-Path $env:APPDATA "Wireshark\ai_assistant"
$ConfigPath = Join-Path $DataDir "config.json"
$KeyPath = Join-Path $DataDir "api_key.dpapi"
$KeyStatePath = Join-Path $DataDir "key_state.json"
$WaitVbs = Join-Path $DataDir "wait_for_file.vbs"
$InstallLua = Join-Path $DataDir "install.lua"
$RunBridge = Join-Path $Root "run_bridge.py"

function Write-Step([string]$Text) {
    Write-Host ""
    Write-Host "==> $Text" -ForegroundColor Cyan
}

function Find-Python {
    param([string]$Requested)
    if ($Requested) {
        if (-not (Test-Path -LiteralPath $Requested)) { throw "Python was not found: $Requested" }
        return (Resolve-Path -LiteralPath $Requested).Path
    }
    $command = Get-Command python -ErrorAction SilentlyContinue
    if ($command) { return $command.Source }
    $launcher = Get-Command py -ErrorAction SilentlyContinue
    if ($launcher) {
        $path = & py -3 -c "import sys; print(sys.executable)" 2>$null
        if ($LASTEXITCODE -eq 0 -and $path) { return $path.Trim() }
    }
    throw "Python 3 was not found. Install Python 3.9+ and add it to PATH, or pass -Python <path>."
}

function Find-Pythonw([string]$PythonExe) {
    $candidate = Join-Path (Split-Path -Parent $PythonExe) "pythonw.exe"
    if (Test-Path -LiteralPath $candidate) { return $candidate }
    Write-Warning "pythonw.exe was not found next to $PythonExe; using python.exe (a console window may flash)."
    return $PythonExe
}

function Find-Tshark {
    param([string]$Requested)
    if ($Requested) {
        if (-not (Test-Path -LiteralPath $Requested)) { throw "TShark was not found: $Requested" }
        return (Resolve-Path -LiteralPath $Requested).Path
    }
    $command = Get-Command tshark -ErrorAction SilentlyContinue
    if ($command) { return $command.Source }
    foreach ($base in @($env:ProgramFiles, ${env:ProgramFiles(x86)})) {
        if ($base) {
            $candidate = Join-Path $base "Wireshark\tshark.exe"
            if (Test-Path -LiteralPath $candidate) { return $candidate }
        }
    }
    return $null
}

function Get-WiresharkVersion([string]$TsharkExe) {
    if ($TsharkExe) {
        try {
            $line = (& $TsharkExe -v 2>$null | Select-Object -First 1)
            if ($line -match '(\d+)\.(\d+)') { return "$($Matches[1]).$($Matches[2])" }
        } catch {
            # Fall through to the plugin directory scan.
        }
    }
    $pluginsRoot = Join-Path $env:APPDATA "Wireshark\plugins"
    if (Test-Path -LiteralPath $pluginsRoot) {
        $dir = Get-ChildItem -LiteralPath $pluginsRoot -Directory |
            Where-Object { $_.Name -match '^\d+\.\d+$' } |
            Sort-Object { [version]$_.Name } -Descending |
            Select-Object -First 1
        if ($dir) { return $dir.Name }
    }
    return $null
}

function Read-Default([string]$Prompt, [string]$Default) {
    $value = Read-Host "$Prompt [$Default]"
    if ([string]::IsNullOrWhiteSpace($value)) { return $Default }
    return $value.Trim()
}

function Test-LocalEndpoint([string]$Url) {
    return ($Url -match '^http://(127\.0\.0\.1|localhost|\[::1\])(:\d+)?(/|$)')
}

function ConvertTo-PlainText([System.Security.SecureString]$Secure) {
    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($Secure)
    try {
        return [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
    } finally {
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
    }
}

function Get-ApiKeyList([string]$Text) {
    $keys = @()
    if ([string]::IsNullOrWhiteSpace($Text)) { return $keys }
    $seen = @{}
    foreach ($part in ($Text -split '[\r\n,;]+')) {
        $key = $part.Trim()
        if ($key -and -not $seen.ContainsKey($key)) {
            $seen[$key] = $true
            $keys += $key
        }
    }
    return $keys
}

function Get-StoredApiKeys {
    $keys = @()
    if (-not (Test-Path -LiteralPath $KeyPath)) { return $keys }
    try {
        $encrypted = (Get-Content -LiteralPath $KeyPath -Raw).Trim()
        if (-not $encrypted) { return $keys }
        $secure = ConvertTo-SecureString -String $encrypted
        $plain = ConvertTo-PlainText $secure
        try {
            return @(Get-ApiKeyList $plain)
        } finally {
            $plain = $null
            $secure = $null
        }
    } catch {
        return $keys
    }
}

function Get-StoredKeyCount {
    return @(Get-StoredApiKeys).Count
}

function Save-ApiKeyList([string[]]$Keys) {
    foreach ($key in $Keys) {
        if ($key.Length -lt 20) {
            Write-Warning "One of the API keys is only $($key.Length) characters long, which is unusual. Make sure it is a real key and not an example placeholder."
            break
        }
    }
    $joined = ($Keys -join "`n")
    $secureToStore = ConvertTo-SecureString -String $joined -AsPlainText -Force
    $encrypted = ConvertFrom-SecureString -SecureString $secureToStore
    Set-Content -LiteralPath $KeyPath -Value $encrypted -Encoding ASCII -NoNewline
    $joined = $null
    $secureToStore = $null
    # The remembered index belongs to the previous list; start from key #1.
    if (Test-Path -LiteralPath $KeyStatePath) {
        Remove-Item -LiteralPath $KeyStatePath -Force
    }
}

# --------------------------------------------------------------------- checks
if (-not (Test-Path -LiteralPath $RunBridge)) {
    throw "run_bridge.py was not found next to setup.ps1. Run this script from the project folder."
}

Write-Step "Checking Python"
$PythonExe = Find-Python $Python
$versionText = & $PythonExe -c "import sys; print('%d.%d.%d' % sys.version_info[:3])"
if ($LASTEXITCODE -ne 0) { throw "Could not run Python: $PythonExe" }
$version = [version]$versionText.Trim()
if ($version -lt [version]"3.9") {
    throw "Python 3.9 or newer is required (found $version)."
}
$Pythonw = Find-Pythonw $PythonExe
Write-Host "Python: $PythonExe ($version)"
Write-Host "pythonw: $Pythonw"

Write-Step "Checking Wireshark / TShark"
$TsharkExe = Find-Tshark $Tshark
if (-not $TsharkExe) {
    Write-Warning "TShark was not found. Packet analysis will be unavailable until wireshark.tshark_path is set in config.json."
} else {
    Write-Host "TShark: $TsharkExe"
}
$PluginVersion = Get-WiresharkVersion $TsharkExe
if (-not $PluginVersion) {
    $PluginVersion = Read-Default "Wireshark major.minor version (for the plugin folder)" "4.6"
}
$PluginDir = Join-Path $env:APPDATA "Wireshark\plugins\$PluginVersion"

New-Item -ItemType Directory -Force -Path $DataDir | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $DataDir "jobs") | Out-Null

# ------------------------------------------------------------------- settings
$existing = $null
$previousBaseUrl = ""
if (Test-Path -LiteralPath $ConfigPath) {
    try {
        $previous = Get-Content -LiteralPath $ConfigPath -Raw -Encoding UTF8 | ConvertFrom-Json
        if ($previous.base_url) {
            $previousBaseUrl = ([string]$previous.base_url).Trim().TrimEnd('/')
        }
        if (-not $Reconfigure) {
            $existing = $previous
        }
    } catch {
        Write-Warning "The existing config.json could not be read and will be replaced."
        $existing = $null
    }
}

$useExisting = $false
if ($existing -and -not $BaseUrl -and -not $Model) {
    Write-Host ""
    Write-Host "Existing configuration:"
    Write-Host "  base_url: $($existing.base_url)"
    Write-Host "  model:    $($existing.model)"
    $keep = Read-Default "Keep these settings? (Y/N)" "Y"
    if ($keep -match '^(y|yes|)$') {
        $BaseUrl = [string]$existing.base_url
        $Model = [string]$existing.model
        $useExisting = $true
    }
}

if (-not $BaseUrl -or -not $Model) {
    Write-Step "Select a model provider"
    Write-Host "  1) OpenAI            https://api.openai.com/v1"
    Write-Host "  2) OpenRouter        https://openrouter.ai/api/v1"
    Write-Host "  3) DeepSeek          https://api.deepseek.com/v1"
    Write-Host "  4) Groq              https://api.groq.com/openai/v1"
    Write-Host "  5) Google Gemini     https://generativelanguage.googleapis.com/v1beta/openai"
    Write-Host "  6) Ollama (local)    http://localhost:11434/v1"
    Write-Host "  7) Custom OpenAI-compatible endpoint"
    $choice = Read-Default "Choice" "1"
    switch ($choice) {
        "1" { $BaseUrl = "https://api.openai.com/v1"; $Model = "gpt-4.1-mini" }
        "2" { $BaseUrl = "https://openrouter.ai/api/v1"; $Model = "openai/gpt-4.1-mini" }
        "3" { $BaseUrl = "https://api.deepseek.com/v1"; $Model = "deepseek-chat" }
        "4" { $BaseUrl = "https://api.groq.com/openai/v1"; $Model = "llama-3.3-70b-versatile" }
        "5" { $BaseUrl = "https://generativelanguage.googleapis.com/v1beta/openai"; $Model = "gemini-2.5-flash" }
        "6" { $BaseUrl = "http://localhost:11434/v1"; $Model = "qwen2.5:7b" }
        "7" {
            $BaseUrl = Read-Default "Base URL (must end with /v1)" ""
            $Model = Read-Default "Model name" ""
        }
        default { throw "Unknown choice: $choice" }
    }
    if (-not $BaseUrl -or -not $Model) { throw "Both base_url and model are required." }
}

$BaseUrl = $BaseUrl.Trim().TrimEnd('/')
if (-not ($BaseUrl -match '^https://' -or (Test-LocalEndpoint $BaseUrl))) {
    throw "base_url must use https:// (http:// is allowed only for localhost)."
}

$providerChanged = ($previousBaseUrl -and $previousBaseUrl -ne $BaseUrl)
if ($providerChanged) {
    $removedKey = $false
    if (Test-Path -LiteralPath $KeyPath) {
        Remove-Item -LiteralPath $KeyPath -Force
        $removedKey = $true
    }
    if (Test-Path -LiteralPath $KeyStatePath) {
        Remove-Item -LiteralPath $KeyStatePath -Force
    }
    if ($removedKey) {
        Write-Warning "The model provider changed. The previous DPAPI-protected API key(s) were removed; enter key(s) for the new provider."
    }
}

# ------------------------------------------------------------------ api key
Write-Step "API key"
$keyStatus = "NOT configured"
$keyCount = 0
$envKeyText = ""
foreach ($envName in @("WIRESHARK_AI_API_KEYS", "WIRESHARK_AI_API_KEY")) {
    foreach ($scope in @("Process", "User")) {
        if (-not $envKeyText) {
            $envKeyText = [Environment]::GetEnvironmentVariable($envName, $scope)
        }
    }
}
$envKeys = @(Get-ApiKeyList $envKeyText)

if ($ApiKey) {
    $providedKeys = @(Get-ApiKeyList $ApiKey)
    if ($providedKeys.Count -eq 0) { throw "The -ApiKey value is empty or invalid." }
    Save-ApiKeyList $providedKeys
    $keyCount = $providedKeys.Count
    $keyStatus = if ($keyCount -eq 1) { "stored with DPAPI" } else { "$keyCount keys stored with DPAPI" }
    Write-Host "Stored $keyCount API key(s) with DPAPI for the current Windows user."
} elseif ((Test-Path -LiteralPath $KeyPath) -and -not $Reconfigure) {
    $keyCount = Get-StoredKeyCount
    Write-Host "Keeping the existing DPAPI-protected API key(s)."
    $keyStatus = if ($keyCount -gt 1) { "$keyCount keys stored with DPAPI (existing)" } else { "stored with DPAPI (existing)" }
} elseif ($envKeys.Count -gt 0) {
    $keyCount = $envKeys.Count
    Write-Host "Using $keyCount API key(s) from the environment; no key was stored."
    $keyStatus = if ($keyCount -gt 1) { "$keyCount keys from WIRESHARK_AI_API_KEYS" } else { "from WIRESHARK_AI_API_KEY" }
} elseif (Test-LocalEndpoint $BaseUrl) {
    Write-Host "Local endpoint selected; no API key is required."
    $keyStatus = "not required (local endpoint)"
} else {
    $keys = New-Object System.Collections.Generic.List[string]
    $existingKeys = @(Get-StoredApiKeys)
    if ($existingKeys.Count -gt 0) {
        Write-Host "Found $($existingKeys.Count) existing DPAPI-protected API key(s)."
        $keepExisting = Read-Default "Keep them and add backup keys? (Y/N)" "Y"
        if ($keepExisting -match '^(y|yes|)$') {
            foreach ($existingKey in $existingKeys) {
                if (-not $keys.Contains($existingKey)) { $keys.Add($existingKey) }
            }
        }
    }
    $initialCount = $keys.Count
    while ($keys.Count -lt 10) {
        $label = if ($keys.Count -eq 0) {
            "API key #1 (input is hidden; leave empty to cancel)"
        } else {
            "Backup API key #$($keys.Count + 1) (input is hidden; leave empty to finish)"
        }
        $secure = Read-Host -AsSecureString $label
        $plain = ConvertTo-PlainText $secure
        $secure = $null
        if ([string]::IsNullOrWhiteSpace($plain)) { break }
        $trimmed = $plain.Trim()
        $plain = $null
        if ($keys.Contains($trimmed)) {
            Write-Warning "That key is already in the list; ignored."
        } else {
            $keys.Add($trimmed)
            Write-Host "Added API key #$($keys.Count)."
        }
        if ($keys.Count -ge 10) { break }
        $more = Read-Default "Add another API key for automatic failover? (Y/N)" "N"
        if ($more -notmatch '^(y|yes)$') { break }
    }
    if ($keys.Count -eq 0) {
        if (Test-Path -LiteralPath $KeyPath) {
            $keyCount = Get-StoredKeyCount
            Write-Host "Keeping the existing DPAPI-protected API key(s)."
            $keyStatus = if ($keyCount -gt 1) { "$keyCount keys stored with DPAPI (existing)" } else { "stored with DPAPI (existing)" }
        } else {
            Write-Warning "No key was stored. Requests will fail until WIRESHARK_AI_API_KEYS is set or setup.ps1 is re-run."
        }
    } elseif ($keys.Count -eq $initialCount) {
        $keyCount = $keys.Count
        Write-Host "Keeping the existing DPAPI-protected API key(s)."
        $keyStatus = if ($keyCount -gt 1) { "$keyCount keys stored with DPAPI (existing)" } else { "stored with DPAPI (existing)" }
    } else {
        Save-ApiKeyList $keys.ToArray()
        $keyCount = $keys.Count
        $keyStatus = if ($keyCount -eq 1) { "stored with DPAPI" } else { "$keyCount keys stored with DPAPI (automatic failover)" }
        Write-Host "Stored $keyCount API key(s) with DPAPI for the current Windows user."
        if ($keyCount -gt 1) {
            Write-Host "If a key is rejected or out of quota, the assistant will try the next one automatically."
        }
    }
    $keys = $null
    $existingKeys = $null
}

# -------------------------------------------------------------------- config
Write-Step "Writing config.json"
$existingPrivacy = $null
$existingWireshark = $null
$extraHeaders = $null
$requestExtras = $null
$capturePath = $null
$temperature = 0.1
if ($existing) {
    if ($existing.privacy) { $existingPrivacy = $existing.privacy }
    if ($existing.wireshark) {
        $existingWireshark = $existing.wireshark
        if ($existingWireshark.capture_path) { $capturePath = [string]$existingWireshark.capture_path }
    }
    if ($existing.extra_headers) { $extraHeaders = $existing.extra_headers }
    if ($existing.request_extras) { $requestExtras = $existing.request_extras }
    if ($existing.PSObject.Properties.Name -contains "temperature") { $temperature = $existing.temperature }
}

$privacy = [ordered]@{
    redact_secrets = if ($existingPrivacy -and $null -ne $existingPrivacy.redact_secrets) { [bool]$existingPrivacy.redact_secrets } else { $true }
    allow_packet_bytes = if ($existingPrivacy -and $null -ne $existingPrivacy.allow_packet_bytes) { [bool]$existingPrivacy.allow_packet_bytes } else { $false }
    max_tool_output_chars = if ($existingPrivacy -and $existingPrivacy.max_tool_output_chars) { [int]$existingPrivacy.max_tool_output_chars } else { 12000 }
}

$config = [ordered]@{
    base_url = $BaseUrl
    model = $Model
    timeout_seconds = if ($existing -and $existing.timeout_seconds) { [int]$existing.timeout_seconds } else { 60 }
    max_rounds = if ($existing -and $existing.max_rounds) { [int]$existing.max_rounds } else { 8 }
    max_calls_per_round = if ($existing -and $existing.max_calls_per_round) { [int]$existing.max_calls_per_round } else { 8 }
    max_history_messages = if ($existing -and $existing.max_history_messages) { [int]$existing.max_history_messages } else { 40 }
    max_output_chars = if ($existing -and $existing.max_output_chars) { [int]$existing.max_output_chars } else { 12000 }
    temperature = $temperature
    privacy = $privacy
    wireshark = [ordered]@{
        tshark_path = if ($TsharkExe) { $TsharkExe } else { $null }
        capture_path = $capturePath
    }
}
if ($extraHeaders) { $config.extra_headers = $extraHeaders }
if ($requestExtras) { $config.request_extras = $requestExtras }

$config | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $ConfigPath -Encoding UTF8
Write-Host "Wrote $ConfigPath"

# --------------------------------------------------------------- files/copy
Write-Step "Installing plugin files"
Copy-Item -LiteralPath (Join-Path $Root "wireshark_plugin\wait_for_file.vbs") -Destination $WaitVbs -Force

if (-not $SkipPluginCopy) {
    New-Item -ItemType Directory -Force -Path $PluginDir | Out-Null
    $pluginSource = Join-Path $Root "wireshark_plugin\ai_assistant.lua"
    $pluginTarget = Join-Path $PluginDir "ai_assistant.lua"
    Copy-Item -LiteralPath $pluginSource -Destination $pluginTarget -Force
    Write-Host "Copied ai_assistant.lua to $PluginDir"
} else {
    Write-Host "Skipped copying the Lua plugin (-SkipPluginCopy)."
}

Write-Step "Writing install.lua"
$emitArgs = @(
    $RunBridge, "--emit-install",
    "--data-dir", $DataDir,
    "--bridge-dir", $Root,
    "--pythonw", $Pythonw,
    "--config", $ConfigPath,
    "--wait-vbs", $WaitVbs,
    "--timeout", "420"
)
& $PythonExe @emitArgs | Out-Null
if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $InstallLua)) {
    throw "Could not write install.lua."
}

# ------------------------------------------------------------------- selftest
if (-not $SkipSelfTest) {
    Write-Step "Self-test"
    & $PythonExe $RunBridge --selftest --config $ConfigPath
}

# ---------------------------------------------------------------------- done
Write-Host ""
Write-Host "============================================================" -ForegroundColor Green
Write-Host " Wireshark AI Assistant is installed." -ForegroundColor Green
Write-Host "============================================================" -ForegroundColor Green
Write-Host ""
Write-Host "Data directory : $DataDir"
Write-Host "Config         : $ConfigPath"
Write-Host "Plugin         : $(Join-Path $PluginDir 'ai_assistant.lua')"
Write-Host "Model endpoint : $BaseUrl"
Write-Host "Model          : $Model"
Write-Host "API key        : $keyStatus"
Write-Host ""
Write-Host "Restart Wireshark, then open:"
Write-Host "  Tools -> AI Assistant -> Ask... (اسأل)"
Write-Host ""
Write-Host "Examples:"
Write-Host "  - ما أكثر عناوين IP ظهوراً في هذا الملف؟"
Write-Host "  - اعرض لي جلسات TCP التي تحتوي على أخطاء"
Write-Host "  - حلل حركة DNS واشرح أي شيء مريب"
Write-Host ""
Write-Host "If you used the previous ai_bridge.py / wireshark_ai_chat.lua plugin, it is separate."
Write-Host "Remove those old files manually if you no longer need them." -ForegroundColor DarkGray
Write-Host ""
