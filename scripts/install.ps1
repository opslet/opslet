# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com>
#
# One-click installer for opslet on Windows (amd64, 386, arm64).
# Compatible with Windows PowerShell 5.1+ and PowerShell 7+.

[CmdletBinding()]
param(
    [string]$Version,
    [string]$Tls,
    [switch]$InstallAgent,
    [switch]$NoAgent,
    [switch]$InstallCli,
    [switch]$NoCli,
    [string]$BinDir,
    [string]$Config,
    [switch]$UpdateConfig,
    [string[]]$Unset,
    [switch]$ForceConfig,
    [switch]$Service,
    [switch]$NoService,
    [string]$ServiceName,
    [string]$BaseUrl,
    [string]$Archive,
    [switch]$SkipVerify,
    [switch]$Insecure,
    [switch]$AddPath,
    [switch]$NoPath,
    [switch]$Uninstall,
    [switch]$Purge,
    [switch]$DryRun,
    [switch]$Help,

    [string]$Token,
    [string]$NodeId,
    [string]$Listen,
    [string]$Console,
    [string]$Mqtt,
    [string]$MqttUser,
    [string]$MqttPass,
    [string]$MqttPrefix,
    [string]$RootDir,
    [string]$Dns,
    [string]$LogLevel,
    [string]$CorsOrigin,
    [string]$TlsServerCert,
    [string]$TlsServerKey,
    [string]$TlsServerCa,
    [string]$TlsClientCa,
    [string]$TlsClientCert,
    [string]$TlsClientKey,
    [switch]$TlsInsecure,
    [switch]$NoTlsInsecure,
    [switch]$Encrypt,
    [switch]$NoEncrypt
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:DefaultBaseUrl = 'https://github.com/opslet/opslet/releases'
$script:DefaultListenAddr = 'http://0.0.0.0:8380'

function Write-InstallLog {
    param([string]$Message)
    [Console]::Out.WriteLine("[opslet-install] $Message")
}

function Write-InstallWarnLog {
    param([string]$Message)
    [Console]::Error.WriteLine("[opslet-install] warning: $Message")
}

function Exit-WithError {
    param([string]$Message)
    [Console]::Error.WriteLine("[opslet-install] error: $Message")
    throw $Message
}

function Show-Usage {
    $helpText = @'
Usage: install.ps1 [options]

One-click installer for opslet agent (and optional opsctl CLI) on Windows (amd64, 386, arm64).
Precedence: defaults < environment variables < CLI parameters.

Installer parameters (with OPSLET_INSTALL_* environment variables):
  -Version <ver>               Release tag or "latest" (env: OPSLET_INSTALL_VERSION, default: latest)
  -Tls <none|builtin|mbedtls>  Agent TLS variant (env: OPSLET_INSTALL_TLS, default: builtin)
  -InstallAgent / -NoAgent     Install opslet agent (env: OPSLET_INSTALL_AGENT, default: 1)
  -InstallCli / -NoCli         Install opsctl CLI (env: OPSLET_INSTALL_CLI, default: 0)
  -BinDir <dir>                Binary install directory (env: OPSLET_INSTALL_BIN_DIR,
                               default: %ProgramFiles%\opslet)
  -Config <path>               Agent config file path (env: OPSLET_INSTALL_CONFIG,
                               default: %ProgramData%\opslet\opslet.conf)
  -UpdateConfig                Incrementally update existing opslet.conf (skip download, back up
                               old config as <config>.bak.<YYYYMMDDHHMMSS>, and restart task;
                               env: OPSLET_INSTALL_UPDATE_CONFIG, default: 0)
  -Unset <keys>                With -UpdateConfig, remove comma-separated config keys or array
                               (e.g. -Unset listen,cors_origin; env: OPSLET_INSTALL_UNSET)
  -ForceConfig                 Overwrite existing config file after backing it up; preserves existing
                               token when -Token/OPSLET_TOKEN is not passed
                               (env: OPSLET_INSTALL_FORCE_CONFIG, default: 0)
  -Service / -NoService        Register and start Windows Scheduled Task (or restart on -UpdateConfig;
                               env: OPSLET_INSTALL_SERVICE, default: 1 when installing agent or
                               updating config, 0 otherwise)
  -ServiceName <name>          Scheduled Task name (env: OPSLET_INSTALL_SERVICE_NAME, default: opslet)
  -BaseUrl <url>               Release base URL (env: OPSLET_INSTALL_BASE_URL,
                               default: https://github.com/opslet/opslet/releases)
  -Archive <path>              Install offline from a local .zip release archive (env: OPSLET_INSTALL_ARCHIVE)
  -SkipVerify                  Skip SHA-256 verification (env: OPSLET_INSTALL_SKIP_VERIFY, default: 0)
  -Insecure                    Skip HTTPS certificate verification when downloading release files;
                               does not set agent tls_insecure (env: OPSLET_INSTALL_INSECURE, default: 0)
  -AddPath / -NoPath           Add BinDir to system PATH (env: OPSLET_INSTALL_ADD_PATH, default: 1)
  -Uninstall                   Uninstall Scheduled Task and binaries (env: OPSLET_INSTALL_UNINSTALL, default: 0)
  -Purge                       With -Uninstall, also remove config file, <config>.bak.* backups,
                               and empty config dir (env: OPSLET_INSTALL_PURGE, default: 0)
  -DryRun                      Print planned actions without modifying the system
                               (env: OPSLET_INSTALL_DRY_RUN, default: 0)
  -Help                        Show this help message

Agent config parameters written to opslet.conf (reuse OPSLET_* environment variables):
  -Token <str>                 Shared secret token (env: OPSLET_TOKEN; random token generated if unset)
  -NodeId <str>                Node identifier (env: OPSLET_NODE_ID)
  -Listen <url>                Direct listen URL (env: OPSLET_LISTEN; defaults to http://0.0.0.0:8380
                               when -Listen, -Console, and -Mqtt are all unset)
  -Console <url>               Reverse console URL (env: OPSLET_CONSOLE)
  -Mqtt <url>                  MQTT broker URL (env: OPSLET_MQTT)
  -MqttUser <str>              MQTT username (env: OPSLET_MQTT_USER)
  -MqttPass <str>              MQTT password (env: OPSLET_MQTT_PASS)
  -MqttPrefix <str>            MQTT topic prefix (env: OPSLET_MQTT_PREFIX)
  -RootDir <dir>               Root directory sandbox (env: OPSLET_ROOT_DIR)
  -Dns <addr>                  Custom upstream UDP DNS server (env: OPSLET_DNS)
  -LogLevel <level>            Runtime log level (env: OPSLET_LOG_LEVEL)
  -CorsOrigin <str>            Direct HTTP CORS origin (env: OPSLET_CORS_ORIGIN)
  -TlsServerCert <path>        Server TLS cert PEM path (env: OPSLET_TLS_SERVER_CERT)
  -TlsServerKey <path>         Server TLS key PEM path (env: OPSLET_TLS_SERVER_KEY)
  -TlsServerCa <path>          Server mTLS client CA PEM path (env: OPSLET_TLS_SERVER_CA)
  -TlsClientCa <path>          Client upstream CA PEM path (env: OPSLET_TLS_CLIENT_CA)
  -TlsClientCert <path>        Client mTLS cert PEM path (env: OPSLET_TLS_CLIENT_CERT)
  -TlsClientKey <path>         Client mTLS key PEM path (env: OPSLET_TLS_CLIENT_KEY)
  -TlsInsecure / -NoTlsInsecure
                               Skip outbound TLS cert verification (env: OPSLET_TLS_INSECURE)
  -Encrypt / -NoEncrypt        Enable or disable optional payload encryption (env: OPSLET_ENCRYPT)
'@
    [Console]::Out.WriteLine($helpText)
}

function Get-EnvString {
    param(
        [string]$Name,
        [string]$Default = ''
    )
    $val = [Environment]::GetEnvironmentVariable($Name)
    if ([string]::IsNullOrEmpty($val)) {
        return $Default
    }
    return $val
}

function ConvertTo-StrictBool {
    param(
        [string]$Name,
        [string]$Raw
    )
    switch ($Raw.Trim().ToLowerInvariant()) {
        '1'     { return $true }
        'true'  { return $true }
        'yes'   { return $true }
        'on'    { return $true }
        '0'     { return $false }
        'false' { return $false }
        'no'    { return $false }
        'off'   { return $false }
        default {
            Exit-WithError "invalid boolean value for ${Name}: '$Raw' (expected 1/0/true/false/yes/no/on/off)"
        }
    }
}

function Test-NoCrLf {
    param(
        [string]$Name,
        [string]$Value
    )
    if ($null -ne $Value -and ($Value.Contains("`r") -or $Value.Contains("`n"))) {
        Exit-WithError "value for $Name must not contain CR or LF characters"
    }
}

function Test-SafePathValue {
    param(
        [string]$Name,
        [string]$Value
    )
    if ([string]::IsNullOrWhiteSpace($Value)) {
        Exit-WithError "$Name must not be empty"
    }
    Test-NoCrLf -Name $Name -Value $Value
    if ($Value.Contains('"')) {
        Exit-WithError "value for $Name must not contain double quotes"
    }
}

function Resolve-NormalizedPath {
    param([string]$PathValue)
    if ([System.IO.Path]::IsPathRooted($PathValue)) {
        return [System.IO.Path]::GetFullPath($PathValue)
    }
    return [System.IO.Path]::GetFullPath([System.IO.Path]::Combine($PWD.ProviderPath, $PathValue))
}

function Test-ServiceName {
    param([string]$Name)
    if ([string]::IsNullOrWhiteSpace($Name) -or $Name -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]*$') {
        Exit-WithError "invalid service name: '$Name' (must match ^[A-Za-z0-9][A-Za-z0-9._-]*$)"
    }
}

function ConvertTo-UnsetKeyList {
    param([string[]]$RawItems)
    $list = New-Object System.Collections.Generic.List[string]
    if ($null -eq $RawItems) {
        return ,$list
    }
    foreach ($entry in $RawItems) {
        if ([string]::IsNullOrWhiteSpace($entry)) {
            continue
        }
        foreach ($part in ($entry -split ',')) {
            $key = $part.Trim()
            if ([string]::IsNullOrEmpty($key)) {
                continue
            }
            if ($key -notmatch '^[a-z][a-z0-9_]*$') {
                Exit-WithError "invalid config key in -Unset: '$key' (expected snake_case key)"
            }
            if (-not $list.Contains($key)) {
                $list.Add($key)
            }
        }
    }
    return ,$list
}

function Test-IsAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Confirm-Administrator {
    param([string]$Reason)
    if (-not (Test-IsAdministrator)) {
        Exit-WithError "Administrator privileges are required to $Reason; rerun in an elevated PowerShell window"
    }
}

function Resolve-TargetArch {
    # Prefer Machine-level PROCESSOR_ARCHITECTURE to detect native OS arch even under x64 emulation on Windows ARM64.
    $arch = [Environment]::GetEnvironmentVariable('PROCESSOR_ARCHITECTURE', [EnvironmentVariableTarget]::Machine)
    if ([string]::IsNullOrEmpty($arch)) {
        $arch = $env:PROCESSOR_ARCHITEW6432
    }
    if ([string]::IsNullOrEmpty($arch)) {
        $arch = $env:PROCESSOR_ARCHITECTURE
    }
    if ([string]::IsNullOrEmpty($arch)) {
        Exit-WithError 'unable to detect Windows architecture; prebuilt Windows releases support windows-amd64, windows-386, and windows-arm64'
    }
    switch ($arch.Trim().ToUpperInvariant()) {
        'AMD64' { return 'amd64' }
        'ARM64' { return 'arm64' }
        'X86'   { return '386' }
        default {
            Exit-WithError "unsupported Windows architecture '$arch'; prebuilt Windows releases support windows-amd64, windows-386, and windows-arm64"
        }
    }
}

function Invoke-EnableTls12 {
    $protocols = [Net.SecurityProtocolType]::Tls12
    if ([Enum]::GetNames([Net.SecurityProtocolType]) -contains 'Tls13') {
        $protocols = $protocols -bor [Net.SecurityProtocolType]::Tls13
    }
    [Net.ServicePointManager]::SecurityProtocol = $protocols
}

function Get-InsecureCertValidationCallback {
    if (-not ('OpsletInstallerInsecureTls' -as [type])) {
        Add-Type -TypeDefinition @'
using System.Net.Security;
public static class OpsletInstallerInsecureTls {
    public static readonly RemoteCertificateValidationCallback Callback =
        delegate { return true; };
}
'@
    }
    return [OpsletInstallerInsecureTls]::Callback
}

function Resolve-LatestVersion {
    param(
        [string]$ReleaseBaseUrl,
        [bool]$Insecure = $false
    )
    $latestUrl = "$ReleaseBaseUrl/latest"
    $finalUri = $null
    $body = $null

    if ($Insecure -and $PSVersionTable.PSVersion.Major -ge 6) {
        $handler = $null
        $client = $null
        try {
            $handler = New-Object System.Net.Http.HttpClientHandler
            $handler.AllowAutoRedirect = $true
            $handler.ServerCertificateCustomValidationCallback = [System.Net.Http.HttpClientHandler]::DangerousAcceptAnyServerCertificateValidator
            $client = New-Object System.Net.Http.HttpClient($handler)
            $client.Timeout = [TimeSpan]::FromSeconds(30)
            $client.DefaultRequestHeaders.UserAgent.ParseAdd('opslet-installer')
            foreach ($method in @('HEAD', 'GET')) {
                $reqMsg = $null
                $resp = $null
                try {
                    $reqMsg = New-Object System.Net.Http.HttpRequestMessage(([System.Net.Http.HttpMethod]::new($method)), $latestUrl)
                    $resp = $client.SendAsync($reqMsg).GetAwaiter().GetResult()
                    $statusCode = [int]$resp.StatusCode
                    if ($statusCode -ge 300 -and $statusCode -lt 400 -and $null -ne $resp.Headers.Location) {
                        $loc = $resp.Headers.Location
                        if (-not $loc.IsAbsoluteUri -and $null -ne $resp.RequestMessage -and $null -ne $resp.RequestMessage.RequestUri) {
                            $loc = New-Object System.Uri($resp.RequestMessage.RequestUri, $loc)
                        }
                        $finalUri = $loc.OriginalString
                        if ($finalUri -match '/tag/([^/?#]+)') {
                            return $Matches[1]
                        }
                    }
                    $null = $resp.EnsureSuccessStatusCode()
                    if ($null -ne $resp.RequestMessage -and $null -ne $resp.RequestMessage.RequestUri) {
                        $finalUri = $resp.RequestMessage.RequestUri.AbsoluteUri
                    }
                    if ($method -eq 'GET' -and ($null -eq $finalUri -or $finalUri -notmatch '/tag/([^/?#]+)')) {
                        $body = $resp.Content.ReadAsStringAsync().GetAwaiter().GetResult()
                    }
                    if ($null -ne $finalUri -and $finalUri -match '/tag/([^/?#]+)') {
                        return $Matches[1]
                    }
                    if (-not [string]::IsNullOrEmpty($body) -and $body -match '/releases/tag/([^"''/?#&<>\s]+)') {
                        return $Matches[1]
                    }
                } catch {
                    if ($method -eq 'GET') {
                        Exit-WithError "failed to resolve latest release tag from ${latestUrl}: $($_.Exception.Message)"
                    }
                } finally {
                    if ($null -ne $resp) { $resp.Dispose() }
                    if ($null -ne $reqMsg) { $reqMsg.Dispose() }
                }
            }
        } finally {
            if ($null -ne $client) {
                $client.Dispose()
            } elseif ($null -ne $handler) {
                $handler.Dispose()
            }
        }

        Exit-WithError "failed to parse release tag from '$finalUri'; specify -Version <tag> explicitly"
    }

    foreach ($method in @('HEAD', 'GET')) {
        try {
            $req = [Net.HttpWebRequest]::Create($latestUrl)
            $req.Method = $method
            $req.AllowAutoRedirect = $true
            $req.UserAgent = 'opslet-installer'
            $resp = $req.GetResponse()
            try {
                $finalUri = $resp.ResponseUri.AbsoluteUri
                if ($method -eq 'GET' -and ($null -eq $finalUri -or $finalUri -notmatch '/tag/([^/?#]+)')) {
                    $reader = New-Object System.IO.StreamReader($resp.GetResponseStream())
                    try {
                        $body = $reader.ReadToEnd()
                    } finally {
                        $reader.Dispose()
                    }
                }
            } finally {
                $resp.Close()
            }
            if ($null -ne $finalUri -and $finalUri -match '/tag/([^/?#]+)') {
                return $Matches[1]
            }
            if (-not [string]::IsNullOrEmpty($body) -and $body -match '/releases/tag/([^"''/?#&<>\s]+)') {
                return $Matches[1]
            }
        } catch {
            if ($method -eq 'GET') {
                Exit-WithError "failed to resolve latest release tag from ${latestUrl}: $($_.Exception.Message)"
            }
        }
    }

    Exit-WithError "failed to parse release tag from '$finalUri'; specify -Version <tag> explicitly"
}

function Invoke-FileDownload {
    param(
        [string]$Uri,
        [string]$OutFile,
        [bool]$Insecure = $false
    )
    $oldProgress = $ProgressPreference
    $ProgressPreference = 'SilentlyContinue'
    try {
        $params = @{
            Uri     = $Uri
            OutFile = $OutFile
        }
        if ($PSVersionTable.PSVersion.Major -lt 6) {
            $params['UseBasicParsing'] = $true
        } elseif ($Insecure) {
            $params['SkipCertificateCheck'] = $true
        }
        Invoke-WebRequest @params
    } catch {
        Exit-WithError "failed to download ${Uri}: $($_.Exception.Message)"
    } finally {
        $ProgressPreference = $oldProgress
    }
}

function Test-ArchiveChecksum {
    param(
        [string]$ArchiveFile,
        [string]$ArchiveName,
        [string]$SumsFile
    )
    $expected = $null
    foreach ($line in (Get-Content -Path $SumsFile)) {
        if ($line -match '^\s*([0-9a-fA-F]{64})\s+\*?(\S+)\s*$') {
            if ($Matches[2] -eq $ArchiveName) {
                $expected = $Matches[1].ToLowerInvariant()
                break
            }
        }
    }
    if ([string]::IsNullOrEmpty($expected)) {
        Exit-WithError "checksum entry for '$ArchiveName' not found in SHA256SUMS.txt"
    }

    $actual = (Get-FileHash -Path $ArchiveFile -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $expected) {
        Exit-WithError "SHA-256 checksum mismatch for $ArchiveName (expected $expected, got $actual)"
    }
    Write-InstallLog "verified SHA-256 checksum for $ArchiveName"
}

function Get-RandomToken {
    $bytes = New-Object byte[] 32
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $rng.GetBytes($bytes)
    } finally {
        $rng.Dispose()
    }
    return ([BitConverter]::ToString($bytes) -replace '-', '').ToLowerInvariant()
}

function Format-ConfigValue {
    param([string]$Value)
    if ($Value.Length -ge 2 -and $Value.StartsWith('"') -and $Value.EndsWith('"')) {
        return "'$Value'"
    }
    if ($Value.Length -ge 2 -and $Value.StartsWith("'") -and $Value.EndsWith("'")) {
        return "`"$Value`""
    }
    if ($Value -match '^\s|\s$') {
        return "`"$Value`""
    }
    return $Value
}

function Test-FileReadable {
    param([string]$Path)
    if (-not (Test-Path -Path $Path -PathType Leaf)) {
        return $false
    }
    try {
        $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        $fs.Dispose()
        return $true
    } catch {
        return $false
    }
}

function Test-FileReadWrite {
    param([string]$Path)
    if (-not (Test-Path -Path $Path -PathType Leaf)) {
        return $false
    }
    try {
        $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::Read)
        $fs.Dispose()
        return $true
    } catch {
        return $false
    }
}

function Test-JsonConfigFile {
    param([string]$Path)
    $raw = [System.IO.File]::ReadAllText($Path, [System.Text.Encoding]::UTF8)
    $trimmed = $raw.TrimStart()
    return $trimmed.StartsWith('{')
}

function Get-ConfigKvValue {
    param(
        [string[]]$Lines,
        [string]$Key
    )
    $found = ''
    foreach ($line in $Lines) {
        $trim = $line.Trim()
        if ([string]::IsNullOrEmpty($trim) -or $trim.StartsWith('#')) {
            continue
        }
        $eqIdx = $trim.IndexOf('=')
        if ($eqIdx -le 0) {
            continue
        }
        $k = $trim.Substring(0, $eqIdx).Trim()
        if ($k -ne $Key) {
            continue
        }
        $v = $trim.Substring($eqIdx + 1).Trim()
        if ($v.Length -ge 2 -and (($v.StartsWith('"') -and $v.EndsWith('"')) -or ($v.StartsWith("'") -and $v.EndsWith("'")))) {
            $v = $v.Substring(1, $v.Length - 2)
        }
        $found = $v
    }
    return $found
}

function Invoke-BackupConfig {
    param([string]$Path)
    $stamp = (Get-Date).ToString('yyyyMMddHHmmss')
    $base = "${Path}.bak.${stamp}"
    $backupPath = $base
    $idx = 0
    $fs = $null
    while ($null -eq $fs) {
        try {
            $fs = [System.IO.File]::Open($backupPath, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
        } catch [System.IO.IOException] {
            if (-not (Test-Path -Path $backupPath)) {
                Exit-WithError "failed to create config backup ${backupPath}: $($_.Exception.Message)"
            }
            $idx++
            $backupPath = "${base}.${idx}"
        }
    }
    $fs.Dispose()

    try {
        $rawBytes = [System.IO.File]::ReadAllBytes($Path)
        [System.IO.File]::WriteAllBytes($backupPath, $rawBytes)
    } catch {
        Remove-Item -Path $backupPath -Force -ErrorAction SilentlyContinue
        throw
    }

    Write-InstallLog "backed up existing config to $backupPath"
    return $backupPath
}

function Write-ConfigText {
    param(
        [string]$Path,
        [string[]]$Lines
    )
    $parent = Split-Path -Path $Path -Parent
    if (-not [string]::IsNullOrEmpty($parent) -and -not (Test-Path -Path $parent)) {
        New-Item -Path $parent -ItemType Directory -Force | Out-Null
    }
    $content = ($Lines -join "`r`n") + "`r`n"
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)

    $tmpPath = "${Path}.tmp." + [Guid]::NewGuid().ToString('N')
    $fs = [System.IO.File]::Open($tmpPath, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
    $fs.Dispose()
    try {
        [System.IO.File]::WriteAllText($tmpPath, $content, $utf8NoBom)
        if (Test-Path -Path $Path -PathType Leaf) {
            [System.IO.File]::Replace($tmpPath, $Path, [NullString]::Value)
        } else {
            [System.IO.File]::Move($tmpPath, $Path)
        }
    } catch {
        Remove-Item -Path $tmpPath -Force -ErrorAction SilentlyContinue
        throw
    }
}

function Write-OpsletConfig {
    param(
        [string]$Path,
        [System.Collections.Specialized.OrderedDictionary]$Entries
    )
    $lines = New-Object System.Collections.Generic.List[string]
    $lines.Add('# Generated by opslet install.ps1')
    foreach ($key in $Entries.Keys) {
        $val = $Entries[$key]
        if (-not [string]::IsNullOrEmpty($val)) {
            $formatted = Format-ConfigValue -Value $val
            $lines.Add("$key = $formatted")
        }
    }
    Write-ConfigText -Path $Path -Lines $lines.ToArray()
}

function Find-ArchiveMember {
    param(
        [string]$RootDir,
        [string]$FileName
    )
    $direct = Join-Path -Path $RootDir -ChildPath $FileName
    if (Test-Path -Path $direct -PathType Leaf) {
        return $direct
    }
    $found = Get-ChildItem -Path $RootDir -Filter $FileName -File -Recurse | Select-Object -First 1
    if ($null -ne $found) {
        return $found.FullName
    }
    return $null
}

function Invoke-StopAgentProcess {
    param(
        [string]$TaskName,
        [string]$AgentExePath
    )
    $existingTask = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($null -ne $existingTask) {
        try {
            Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
        } catch {
            Write-InstallWarnLog "could not stop scheduled task '${TaskName}': $($_.Exception.Message)"
        }
    }

    $normTarget = $null
    if (-not [string]::IsNullOrEmpty($AgentExePath)) {
        try {
            $normTarget = [System.IO.Path]::GetFullPath($AgentExePath).ToLowerInvariant()
        } catch {
            $normTarget = $AgentExePath.ToLowerInvariant()
        }
    }

    $procs = Get-Process -Name 'opslet' -ErrorAction SilentlyContinue
    foreach ($proc in $procs) {
        $procPath = $null
        try {
            $procPath = $proc.Path
        } catch {
            $procPath = $null
        }
        if ($null -ne $procPath -and $null -ne $normTarget -and
            ([System.IO.Path]::GetFullPath($procPath).ToLowerInvariant() -eq $normTarget)) {
            Write-InstallLog "stopping running opslet process (PID $($proc.Id))"
            try {
                Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
                $proc.WaitForExit(5000) | Out-Null
            } catch {
                Write-InstallWarnLog "failed waiting for PID $($proc.Id): $($_.Exception.Message)"
            }
        }
    }
}

function Invoke-RestartAgentTask {
    param(
        [string]$TaskName,
        [string]$AgentExePath,
        [string]$ConfigPath
    )
    $existingTask = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($null -eq $existingTask) {
        Write-InstallWarnLog "Scheduled Task '$TaskName' not found; restart opslet manually"
        return
    }

    $resolvedExe = $AgentExePath
    if ($null -ne $existingTask.Actions -and $existingTask.Actions.Count -gt 0) {
        $taskExec = [string]$existingTask.Actions[0].Execute
        if (-not [string]::IsNullOrWhiteSpace($taskExec)) {
            $resolvedExe = $taskExec.Trim().Trim('"')
        }
    }

    Invoke-StopAgentProcess -TaskName $TaskName -AgentExePath $resolvedExe
    Start-ScheduledTask -TaskName $TaskName
    Start-Sleep -Seconds 1
    $taskInfo = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($null -ne $taskInfo -and $taskInfo.State -eq 'Running') {
        Write-InstallLog "restarted Windows Scheduled Task '$TaskName'"
    } else {
        Write-InstallWarnLog "Scheduled Task '$TaskName' is not in Running state after restart; test foreground with: `"$resolvedExe`" -c `"$ConfigPath`""
    }
}

function Invoke-RegisterAgentTask {
    param(
        [string]$TaskName,
        [string]$AgentExePath,
        [string]$ConfigPath
    )
    $action = New-ScheduledTaskAction -Execute "`"$AgentExePath`"" -Argument "-c `"$ConfigPath`""
    $trigger = New-ScheduledTaskTrigger -AtStartup
    $principal = New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet `
        -AllowStartIfOnBatteries `
        -DontStopIfGoingOnBatteries `
        -StartWhenAvailable `
        -MultipleInstances IgnoreNew `
        -ExecutionTimeLimit ([TimeSpan]::Zero) `
        -RestartCount 999 `
        -RestartInterval (New-TimeSpan -Minutes 1)

    Register-ScheduledTask `
        -TaskName $TaskName `
        -Action $action `
        -Trigger $trigger `
        -Principal $principal `
        -Settings $settings `
        -Description 'opslet remote agent' `
        -Force | Out-Null

    Start-ScheduledTask -TaskName $TaskName
    Start-Sleep -Seconds 1
    $taskInfo = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($null -ne $taskInfo -and $taskInfo.State -eq 'Running') {
        Write-InstallLog "Windows Scheduled Task '$TaskName' is running"
    } else {
        Write-InstallWarnLog "Scheduled Task '$TaskName' is not in Running state; test foreground with: `"$AgentExePath`" -c `"$ConfigPath`""
    }
}

function Invoke-UpdateSystemPath {
    param(
        [string]$Dir,
        [string]$Action
    )
    $subKey = 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment'
    $regKey = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($subKey, $true)
    if ($null -eq $regKey) {
        Write-InstallWarnLog 'unable to open system Environment registry key to update PATH'
        return
    }
    try {
        $current = [string]$regKey.GetValue('Path', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        $normDir = $Dir.TrimEnd('\').ToLowerInvariant()
        $entries = New-Object System.Collections.Generic.List[string]
        $exists = $false
        foreach ($part in ($current -split ';')) {
            if ([string]::IsNullOrWhiteSpace($part)) {
                continue
            }
            $isMatch = ($part.TrimEnd('\').ToLowerInvariant() -eq $normDir)
            if ($isMatch) {
                $exists = $true
                if ($Action -eq 'remove') {
                    continue
                }
            }
            $entries.Add($part)
        }

        if ($Action -eq 'add' -and -not $exists) {
            $entries.Add($Dir)
            $newPath = $entries -join ';'
            $regKey.SetValue('Path', $newPath, [Microsoft.Win32.RegistryValueKind]::ExpandString)
            if (-not ($env:Path -split ';' | Where-Object { $_.TrimEnd('\').ToLowerInvariant() -eq $normDir })) {
                $env:Path = if ([string]::IsNullOrEmpty($env:Path)) { $Dir } else { "$env:Path;$Dir" }
            }
            Write-InstallLog "added '$Dir' to system PATH (open a new shell for PATH changes to take effect)"
        } elseif ($Action -eq 'remove' -and $exists) {
            $newPath = $entries -join ';'
            $regKey.SetValue('Path', $newPath, [Microsoft.Win32.RegistryValueKind]::ExpandString)
            Write-InstallLog "removed '$Dir' from system PATH"
        }
    } finally {
        $regKey.Dispose()
    }
}

function Invoke-VersionProbe {
    param([string]$ExePath)
    $proc = $null
    try {
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = $ExePath
        $psi.Arguments = '--version'
        $psi.UseShellExecute = $false
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $psi.CreateNoWindow = $true
        $keysToRemove = New-Object System.Collections.Generic.List[string]
        foreach ($k in $psi.EnvironmentVariables.Keys) {
            if ($k -like 'OPSLET_*') {
                $keysToRemove.Add([string]$k)
            }
        }
        foreach ($k in $keysToRemove) {
            $psi.EnvironmentVariables.Remove($k)
        }
        $proc = [System.Diagnostics.Process]::Start($psi)
        $stderrTask = $proc.StandardError.ReadToEndAsync()
        $stdout = $proc.StandardOutput.ReadToEnd().Trim()
        if ($proc.WaitForExit(5000)) {
            $null = $stderrTask.Wait(1000)
            if ($proc.ExitCode -eq 0 -and -not [string]::IsNullOrEmpty($stdout)) {
                return $stdout
            }
        }
    } catch {
        Write-InstallWarnLog "version check failed for ${ExePath}: $($_.Exception.Message)"
    } finally {
        if ($null -ne $proc) {
            $proc.Dispose()
        }
    }
    return ''
}

function Test-DirectoryWritable {
    param([string]$DirPath)
    $probe = $DirPath
    while (-not [string]::IsNullOrEmpty($probe) -and -not (Test-Path -Path $probe -PathType Container)) {
        $probe = Split-Path -Path $probe -Parent
    }
    if ([string]::IsNullOrEmpty($probe)) {
        return $false
    }
    $testFile = Join-Path -Path $probe -ChildPath (".opslet-write-test-" + [Guid]::NewGuid().ToString('N'))
    try {
        [System.IO.File]::WriteAllText($testFile, '')
        Remove-Item -Path $testFile -Force -ErrorAction SilentlyContinue
        return $true
    } catch {
        return $false
    }
}

function Resolve-UpdateKeyAction {
    param(
        [string]$Key,
        [System.Collections.Specialized.OrderedDictionary]$Sources,
        [System.Collections.Specialized.OrderedDictionary]$Values,
        [System.Collections.Generic.List[string]]$EnvUnset,
        [System.Collections.Generic.List[string]]$CliUnset
    )
    $src = if ($Sources.Contains($Key)) { [int]$Sources[$Key] } else { 0 }
    $val = if ($Values.Contains($Key)) { [string]$Values[$Key] } else { '' }

    if ($CliUnset.Contains($Key)) {
        if ($src -eq 2 -and -not [string]::IsNullOrEmpty($val)) {
            Exit-WithError "cannot both set and unset '$Key' on the command line"
        }
        return @{ Action = 'unset'; Value = '' }
    }

    if ($src -eq 2) {
        if ([string]::IsNullOrEmpty($val)) {
            return @{ Action = 'unset'; Value = '' }
        }
        return @{ Action = 'set'; Value = $val }
    }

    if ($EnvUnset.Contains($Key)) {
        return @{ Action = 'unset'; Value = '' }
    }

    if ($src -eq 1 -and -not [string]::IsNullOrEmpty($val)) {
        return @{ Action = 'set'; Value = $val }
    }

    return @{ Action = 'keep'; Value = '' }
}

# --- Main flow ---

if ($Help) {
    Show-Usage
    return
}

if ($InstallAgent -and $NoAgent) { Exit-WithError 'cannot specify both -InstallAgent and -NoAgent' }
if ($InstallCli -and $NoCli) { Exit-WithError 'cannot specify both -InstallCli and -NoCli' }
if ($Service -and $NoService) { Exit-WithError 'cannot specify both -Service and -NoService' }
if ($AddPath -and $NoPath) { Exit-WithError 'cannot specify both -AddPath and -NoPath' }
if ($TlsInsecure -and $NoTlsInsecure) { Exit-WithError 'cannot specify both -TlsInsecure and -NoTlsInsecure' }
if ($Encrypt -and $NoEncrypt) { Exit-WithError 'cannot specify both -Encrypt and -NoEncrypt' }

$effVersion = Get-EnvString -Name 'OPSLET_INSTALL_VERSION' -Default 'latest'
if ($PSBoundParameters.ContainsKey('Version')) { $effVersion = $Version }

$effTls = Get-EnvString -Name 'OPSLET_INSTALL_TLS' -Default 'builtin'
if ($PSBoundParameters.ContainsKey('Tls')) { $effTls = $Tls }

$effInstallAgent = $true
$envVal = Get-EnvString -Name 'OPSLET_INSTALL_AGENT'
if (-not [string]::IsNullOrEmpty($envVal)) { $effInstallAgent = ConvertTo-StrictBool -Name 'OPSLET_INSTALL_AGENT' -Raw $envVal }
if ($InstallAgent) { $effInstallAgent = $true }
if ($NoAgent) { $effInstallAgent = $false }

$effInstallCli = $false
$envVal = Get-EnvString -Name 'OPSLET_INSTALL_CLI'
if (-not [string]::IsNullOrEmpty($envVal)) { $effInstallCli = ConvertTo-StrictBool -Name 'OPSLET_INSTALL_CLI' -Raw $envVal }
if ($InstallCli) { $effInstallCli = $true }
if ($NoCli) { $effInstallCli = $false }

$programFilesRoot = if (-not [string]::IsNullOrEmpty($env:ProgramW6432)) { $env:ProgramW6432 } else { $env:ProgramFiles }
$defaultBinDir = Join-Path -Path $programFilesRoot -ChildPath 'opslet'
$effBinDir = Get-EnvString -Name 'OPSLET_INSTALL_BIN_DIR' -Default $defaultBinDir
if ($PSBoundParameters.ContainsKey('BinDir')) { $effBinDir = $BinDir }

$defaultConfig = Join-Path -Path (Join-Path -Path $env:ProgramData -ChildPath 'opslet') -ChildPath 'opslet.conf'
$effConfig = Get-EnvString -Name 'OPSLET_INSTALL_CONFIG' -Default $defaultConfig
if ($PSBoundParameters.ContainsKey('Config')) { $effConfig = $Config }

$effUpdateConfig = $false
$envVal = Get-EnvString -Name 'OPSLET_INSTALL_UPDATE_CONFIG'
if (-not [string]::IsNullOrEmpty($envVal)) { $effUpdateConfig = ConvertTo-StrictBool -Name 'OPSLET_INSTALL_UPDATE_CONFIG' -Raw $envVal }
if ($UpdateConfig) { $effUpdateConfig = $true }

$envUnsetRaw = Get-EnvString -Name 'OPSLET_INSTALL_UNSET'
$envUnsetKeys = ConvertTo-UnsetKeyList -RawItems $(if ([string]::IsNullOrEmpty($envUnsetRaw)) { @() } else { @($envUnsetRaw) })
$cliUnsetKeys = ConvertTo-UnsetKeyList -RawItems $(if ($PSBoundParameters.ContainsKey('Unset') -and $null -ne $Unset) { $Unset } else { @() })

$effForceConfig = $false
$envVal = Get-EnvString -Name 'OPSLET_INSTALL_FORCE_CONFIG'
if (-not [string]::IsNullOrEmpty($envVal)) { $effForceConfig = ConvertTo-StrictBool -Name 'OPSLET_INSTALL_FORCE_CONFIG' -Raw $envVal }
if ($ForceConfig) { $effForceConfig = $true }

$effService = $null
$envVal = Get-EnvString -Name 'OPSLET_INSTALL_SERVICE'
if (-not [string]::IsNullOrEmpty($envVal)) { $effService = ConvertTo-StrictBool -Name 'OPSLET_INSTALL_SERVICE' -Raw $envVal }
if ($Service) { $effService = $true }
if ($NoService) { $effService = $false }

$effServiceName = Get-EnvString -Name 'OPSLET_INSTALL_SERVICE_NAME' -Default 'opslet'
if ($PSBoundParameters.ContainsKey('ServiceName')) { $effServiceName = $ServiceName }

$effBaseUrl = Get-EnvString -Name 'OPSLET_INSTALL_BASE_URL' -Default $script:DefaultBaseUrl
if ($PSBoundParameters.ContainsKey('BaseUrl')) { $effBaseUrl = $BaseUrl }
$effBaseUrl = $effBaseUrl.TrimEnd('/')

$effArchive = Get-EnvString -Name 'OPSLET_INSTALL_ARCHIVE'
if ($PSBoundParameters.ContainsKey('Archive')) { $effArchive = $Archive }

$effSkipVerify = $false
$envVal = Get-EnvString -Name 'OPSLET_INSTALL_SKIP_VERIFY'
if (-not [string]::IsNullOrEmpty($envVal)) { $effSkipVerify = ConvertTo-StrictBool -Name 'OPSLET_INSTALL_SKIP_VERIFY' -Raw $envVal }
if ($SkipVerify) { $effSkipVerify = $true }

$effInsecure = $false
$envVal = Get-EnvString -Name 'OPSLET_INSTALL_INSECURE'
if (-not [string]::IsNullOrEmpty($envVal)) { $effInsecure = ConvertTo-StrictBool -Name 'OPSLET_INSTALL_INSECURE' -Raw $envVal }
if ($Insecure) { $effInsecure = $true }

$effAddPath = $true
$envVal = Get-EnvString -Name 'OPSLET_INSTALL_ADD_PATH'
if (-not [string]::IsNullOrEmpty($envVal)) { $effAddPath = ConvertTo-StrictBool -Name 'OPSLET_INSTALL_ADD_PATH' -Raw $envVal }
if ($AddPath) { $effAddPath = $true }
if ($NoPath) { $effAddPath = $false }

$effUninstall = $false
$envVal = Get-EnvString -Name 'OPSLET_INSTALL_UNINSTALL'
if (-not [string]::IsNullOrEmpty($envVal)) { $effUninstall = ConvertTo-StrictBool -Name 'OPSLET_INSTALL_UNINSTALL' -Raw $envVal }
if ($Uninstall) { $effUninstall = $true }

$effPurge = $false
$envVal = Get-EnvString -Name 'OPSLET_INSTALL_PURGE'
if (-not [string]::IsNullOrEmpty($envVal)) { $effPurge = ConvertTo-StrictBool -Name 'OPSLET_INSTALL_PURGE' -Raw $envVal }
if ($Purge) { $effPurge = $true }

$effDryRun = $false
$envVal = Get-EnvString -Name 'OPSLET_INSTALL_DRY_RUN'
if (-not [string]::IsNullOrEmpty($envVal)) { $effDryRun = ConvertTo-StrictBool -Name 'OPSLET_INSTALL_DRY_RUN' -Raw $envVal }
if ($DryRun) { $effDryRun = $true }

# Agent config values (source: 0 = unset, 1 = env, 2 = CLI)
$envMap = [ordered]@{
    'node_id'         = @{ Env = 'OPSLET_NODE_ID';         Param = 'NodeId';        Val = $NodeId }
    'token'           = @{ Env = 'OPSLET_TOKEN';           Param = 'Token';         Val = $Token }
    'listen'          = @{ Env = 'OPSLET_LISTEN';          Param = 'Listen';        Val = $Listen }
    'console'         = @{ Env = 'OPSLET_CONSOLE';         Param = 'Console';       Val = $Console }
    'mqtt'            = @{ Env = 'OPSLET_MQTT';            Param = 'Mqtt';          Val = $Mqtt }
    'mqtt_user'       = @{ Env = 'OPSLET_MQTT_USER';       Param = 'MqttUser';      Val = $MqttUser }
    'mqtt_pass'       = @{ Env = 'OPSLET_MQTT_PASS';       Param = 'MqttPass';      Val = $MqttPass }
    'mqtt_prefix'     = @{ Env = 'OPSLET_MQTT_PREFIX';     Param = 'MqttPrefix';    Val = $MqttPrefix }
    'root_dir'        = @{ Env = 'OPSLET_ROOT_DIR';        Param = 'RootDir';       Val = $RootDir }
    'dns'             = @{ Env = 'OPSLET_DNS';             Param = 'Dns';           Val = $Dns }
    'log_level'       = @{ Env = 'OPSLET_LOG_LEVEL';       Param = 'LogLevel';      Val = $LogLevel }
    'cors_origin'     = @{ Env = 'OPSLET_CORS_ORIGIN';     Param = 'CorsOrigin';    Val = $CorsOrigin }
    'tls_server_cert' = @{ Env = 'OPSLET_TLS_SERVER_CERT'; Param = 'TlsServerCert'; Val = $TlsServerCert }
    'tls_server_key'  = @{ Env = 'OPSLET_TLS_SERVER_KEY';  Param = 'TlsServerKey';  Val = $TlsServerKey }
    'tls_server_ca'   = @{ Env = 'OPSLET_TLS_SERVER_CA';   Param = 'TlsServerCa';   Val = $TlsServerCa }
    'tls_client_ca'   = @{ Env = 'OPSLET_TLS_CLIENT_CA';   Param = 'TlsClientCa';   Val = $TlsClientCa }
    'tls_client_cert' = @{ Env = 'OPSLET_TLS_CLIENT_CERT'; Param = 'TlsClientCert'; Val = $TlsClientCert }
    'tls_client_key'  = @{ Env = 'OPSLET_TLS_CLIENT_KEY';  Param = 'TlsClientKey';  Val = $TlsClientKey }
}

$cfgValues = [ordered]@{}
$cfgSources = [ordered]@{}
$hasAnyCfgSet = $false
foreach ($key in $envMap.Keys) {
    $spec = $envMap[$key]
    $v = Get-EnvString -Name $spec.Env
    $src = if (-not [string]::IsNullOrEmpty($v)) { 1 } else { 0 }
    if ($PSBoundParameters.ContainsKey($spec.Param)) {
        $v = [string]$spec.Val
        $src = 2
    }
    Test-NoCrLf -Name $key -Value $v
    $cfgValues[$key] = $v
    $cfgSources[$key] = $src
    if ($src -gt 0) {
        $hasAnyCfgSet = $true
    }
}

$cfgTlsInsecure = $null
$cfgTlsInsecureSrc = 0
$envVal = Get-EnvString -Name 'OPSLET_TLS_INSECURE'
if (-not [string]::IsNullOrEmpty($envVal)) {
    $cfgTlsInsecure = ConvertTo-StrictBool -Name 'OPSLET_TLS_INSECURE' -Raw $envVal
    $cfgTlsInsecureSrc = 1
}
if ($TlsInsecure) { $cfgTlsInsecure = $true; $cfgTlsInsecureSrc = 2 }
if ($NoTlsInsecure) { $cfgTlsInsecure = $false; $cfgTlsInsecureSrc = 2 }
if ($cfgTlsInsecureSrc -gt 0) {
    $cfgValues['tls_insecure'] = if ($cfgTlsInsecure) { 'true' } else { 'false' }
    $cfgSources['tls_insecure'] = $cfgTlsInsecureSrc
    $hasAnyCfgSet = $true
}

$cfgEncrypt = $null
$cfgEncryptSrc = 0
$envVal = Get-EnvString -Name 'OPSLET_ENCRYPT'
if (-not [string]::IsNullOrEmpty($envVal)) {
    $cfgEncrypt = ConvertTo-StrictBool -Name 'OPSLET_ENCRYPT' -Raw $envVal
    $cfgEncryptSrc = 1
}
if ($Encrypt) { $cfgEncrypt = $true; $cfgEncryptSrc = 2 }
if ($NoEncrypt) { $cfgEncrypt = $false; $cfgEncryptSrc = 2 }
if ($cfgEncryptSrc -gt 0) {
    $cfgValues['encrypt'] = if ($cfgEncrypt) { 'true' } else { 'false' }
    $cfgSources['encrypt'] = $cfgEncryptSrc
    $hasAnyCfgSet = $true
}

Test-ServiceName -Name $effServiceName
Test-SafePathValue -Name '-BinDir' -Value $effBinDir
Test-SafePathValue -Name '-Config' -Value $effConfig
$effBinDir = Resolve-NormalizedPath -PathValue $effBinDir
$effConfig = Resolve-NormalizedPath -PathValue $effConfig

if ($effUninstall -and $effUpdateConfig) {
    Exit-WithError 'cannot combine -Uninstall with -UpdateConfig'
}
if ($effUpdateConfig -and $effForceConfig) {
    Exit-WithError 'cannot combine -UpdateConfig with -ForceConfig'
}

$agentPath = Join-Path -Path $effBinDir -ChildPath 'opslet.exe'
$cliPath = Join-Path -Path $effBinDir -ChildPath 'opsctl.exe'

# --- Uninstall flow ---

if ($effUninstall) {
    if ($effDryRun) {
        Write-InstallLog '[dry-run] uninstall plan:'
        Write-InstallLog "  task name:    $effServiceName"
        Write-InstallLog "  bin dir:      $effBinDir"
        Write-InstallLog "  remove bins:  $agentPath, $cliPath (if present)"
        Write-InstallLog "  system PATH:  remove $effBinDir (if present)"
        if ($effPurge) {
            Write-InstallLog "  purge config: $effConfig, ${effConfig}.bak.* (and parent directory if empty)"
        } else {
            Write-InstallLog "  keep config:  $effConfig"
        }
        return
    }

    $existingTask = Get-ScheduledTask -TaskName $effServiceName -ErrorAction SilentlyContinue
    if ($null -ne $existingTask) {
        Confirm-Administrator -Reason "remove Scheduled Task '$effServiceName'"
        Invoke-StopAgentProcess -TaskName $effServiceName -AgentExePath $agentPath
        Unregister-ScheduledTask -TaskName $effServiceName -Confirm:$false
        Write-InstallLog "removed Windows Scheduled Task '$effServiceName'"
    } else {
        Invoke-StopAgentProcess -TaskName $effServiceName -AgentExePath $agentPath
    }

    foreach ($bin in @($agentPath, $cliPath)) {
        if (Test-Path -Path $bin) {
            if (-not (Test-DirectoryWritable -DirPath (Split-Path -Path $bin -Parent))) {
                Confirm-Administrator -Reason "remove $bin"
            }
            Remove-Item -Path $bin -Force
            Write-InstallLog "removed $bin"
        }
    }

    if (Test-IsAdministrator) {
        Invoke-UpdateSystemPath -Dir $effBinDir -Action 'remove'
    }

    if (Test-Path -Path $effBinDir -PathType Container) {
        $remaining = Get-ChildItem -Path $effBinDir -Force -ErrorAction SilentlyContinue
        if ($null -eq $remaining -or @($remaining).Count -eq 0) {
            Remove-Item -Path $effBinDir -Force -ErrorAction SilentlyContinue
        }
    }

    if ($effPurge) {
        $cfgDir = Split-Path -Path $effConfig -Parent
        $cfgName = Split-Path -Path $effConfig -Leaf
        if (-not [string]::IsNullOrEmpty($cfgDir) -and (Test-Path -Path $cfgDir -PathType Container) -and
            -not (Test-DirectoryWritable -DirPath $cfgDir)) {
            Confirm-Administrator -Reason "purge $effConfig"
        }
        if (Test-Path -Path $effConfig) {
            Remove-Item -Path $effConfig -Force
            Write-InstallLog "removed config file $effConfig"
        }
        if (-not [string]::IsNullOrEmpty($cfgDir) -and (Test-Path -Path $cfgDir -PathType Container)) {
            $backups = Get-ChildItem -Path $cfgDir -Filter "${cfgName}.bak.*" -File -ErrorAction SilentlyContinue
            foreach ($bak in $backups) {
                Remove-Item -Path $bak.FullName -Force
                Write-InstallLog "removed config backup $($bak.FullName)"
            }
            $remCfg = Get-ChildItem -Path $cfgDir -Force -ErrorAction SilentlyContinue
            if ($null -eq $remCfg -or @($remCfg).Count -eq 0) {
                Remove-Item -Path $cfgDir -Force -ErrorAction SilentlyContinue
            }
        }
    } elseif (Test-Path -Path $effConfig) {
        Write-InstallLog "kept existing config file $effConfig (pass -Purge to remove)"
    }

    Write-InstallLog 'uninstall completed'
    return
}

# --- Update-config flow ---

if ($effUpdateConfig) {
    if ($null -eq $effService) {
        $effService = $true
    }

    $managedKeys = @($cfgValues.Keys)
    foreach ($mk in $managedKeys) {
        $null = Resolve-UpdateKeyAction -Key $mk -Sources $cfgSources -Values $cfgValues -EnvUnset $envUnsetKeys -CliUnset $cliUnsetKeys
    }

    if (-not $hasAnyCfgSet -and $envUnsetKeys.Count -eq 0 -and $cliUnsetKeys.Count -eq 0) {
        Write-InstallLog 'no configuration changes specified; nothing to update'
        return
    }

    if ($effDryRun) {
        $canRead = Test-FileReadable -Path $effConfig
        if ($canRead -and (Test-JsonConfigFile -Path $effConfig)) {
            Exit-WithError "-UpdateConfig only supports key=value config files; edit JSON $effConfig manually or use -ForceConfig"
        }
        Write-InstallLog '[dry-run] update-config plan:'
        Write-InstallLog "  config:       $effConfig"
        if (-not $canRead) {
            Write-InstallLog "  note:         cannot read $effConfig without elevated privileges; format check skipped in dry-run"
        }
        Write-InstallLog "  backup:       ${effConfig}.bak.<YYYYMMDDHHMMSS>"
        $printedUnset = New-Object System.Collections.Generic.HashSet[string]
        foreach ($mk in $managedKeys) {
            $res = Resolve-UpdateKeyAction -Key $mk -Sources $cfgSources -Values $cfgValues -EnvUnset $envUnsetKeys -CliUnset $cliUnsetKeys
            if ($res.Action -eq 'set') {
                if ($mk -eq 'token' -or $mk -eq 'mqtt_pass') {
                    Write-InstallLog "  set $mk = <provided>"
                } else {
                    Write-InstallLog "  set $mk = $($res.Value)"
                }
            } elseif ($res.Action -eq 'unset') {
                Write-InstallLog "  unset $mk"
                $null = $printedUnset.Add($mk)
            }
        }
        foreach ($uk in @($envUnsetKeys) + @($cliUnsetKeys)) {
            if ($printedUnset.Add($uk)) {
                Write-InstallLog "  unset $uk"
            }
        }
        if ($effService) {
            Write-InstallLog "  service:      restart Scheduled Task '$effServiceName'"
        } else {
            Write-InstallLog '  service:      skip restart (-NoService)'
        }
        return
    }

    $cfgDir = Split-Path -Path $effConfig -Parent
    if (-not (Test-DirectoryWritable -DirPath $cfgDir)) {
        Confirm-Administrator -Reason "update configuration file '$effConfig'"
    }
    if ((Test-Path -Path $effConfig -PathType Leaf) -and -not (Test-FileReadWrite -Path $effConfig)) {
        Confirm-Administrator -Reason "update configuration file '$effConfig'"
    }
    if ($effService) {
        Confirm-Administrator -Reason "restart Windows Scheduled Task '$effServiceName'"
    }

    if (-not (Test-Path -Path $effConfig -PathType Leaf)) {
        Exit-WithError "config file not found: $effConfig; run normal installation first"
    }
    if (Test-JsonConfigFile -Path $effConfig) {
        Exit-WithError "-UpdateConfig only supports key=value config files; edit JSON $effConfig manually or use -ForceConfig"
    }

    $origLines = [System.IO.File]::ReadAllLines($effConfig, [System.Text.Encoding]::UTF8)
    $mergedLines = New-Object System.Collections.Generic.List[string]
    $seenKeys = New-Object System.Collections.Generic.HashSet[string]

    foreach ($line in $origLines) {
        $trim = $line.Trim()
        if ([string]::IsNullOrEmpty($trim) -or $trim.StartsWith('#') -or $trim.IndexOf('=') -le 0) {
            $mergedLines.Add($line)
            continue
        }
        $eqIdx = $trim.IndexOf('=')
        $k = $trim.Substring(0, $eqIdx).Trim()
        $res = Resolve-UpdateKeyAction -Key $k -Sources $cfgSources -Values $cfgValues -EnvUnset $envUnsetKeys -CliUnset $cliUnsetKeys
        if ($res.Action -eq 'unset') {
            $null = $seenKeys.Add($k)
            continue
        }
        if ($res.Action -eq 'set') {
            if ($seenKeys.Add($k)) {
                $formatted = Format-ConfigValue -Value $res.Value
                $mergedLines.Add("$k = $formatted")
            }
            continue
        }
        $mergedLines.Add($line)
        $null = $seenKeys.Add($k)
    }

    foreach ($mk in $managedKeys) {
        $res = Resolve-UpdateKeyAction -Key $mk -Sources $cfgSources -Values $cfgValues -EnvUnset $envUnsetKeys -CliUnset $cliUnsetKeys
        if ($res.Action -eq 'set' -and $seenKeys.Add($mk)) {
            $formatted = Format-ConfigValue -Value $res.Value
            $mergedLines.Add("$mk = $formatted")
        }
    }

    $mergedArr = $mergedLines.ToArray()
    $mergedToken = Get-ConfigKvValue -Lines $mergedArr -Key 'token'
    if ([string]::IsNullOrEmpty($mergedToken)) {
        Exit-WithError 'resulting configuration has no token; opslet requires a non-empty token'
    }

    $null = Invoke-BackupConfig -Path $effConfig
    Write-ConfigText -Path $effConfig -Lines $mergedArr
    Write-InstallLog "updated config file $effConfig"

    if ($effService) {
        Invoke-RestartAgentTask -TaskName $effServiceName -AgentExePath $agentPath -ConfigPath $effConfig
    }
    return
}

if ($envUnsetKeys.Count -gt 0 -or $cliUnsetKeys.Count -gt 0) {
    Write-InstallWarnLog '-Unset is only used with -UpdateConfig; ignoring'
}

# --- Validate install parameters ---

$targetArch = Resolve-TargetArch
$targetPlatform = "windows-${targetArch}"

if ([string]::IsNullOrWhiteSpace($effVersion)) { Exit-WithError '-Version must not be empty' }
if ([string]::IsNullOrWhiteSpace($effBaseUrl)) { Exit-WithError '-BaseUrl must not be empty' }
Test-NoCrLf -Name '-Version' -Value $effVersion
Test-NoCrLf -Name '-BaseUrl' -Value $effBaseUrl
Test-NoCrLf -Name '-Archive' -Value $effArchive

$effTls = $effTls.Trim().ToLowerInvariant()
if ($effTls -notin @('none', 'builtin', 'mbedtls')) {
    Exit-WithError "invalid -Tls variant '$effTls' (expected none, builtin, or mbedtls)"
}

if (-not $effInstallAgent -and -not $effInstallCli) {
    Exit-WithError 'nothing to install: both opslet agent and opsctl CLI are disabled'
}

if ($null -eq $effService) {
    $effService = $effInstallAgent
} elseif (-not $effInstallAgent -and $effService) {
    Write-InstallWarnLog 'ignoring -Service because opslet agent installation is disabled'
    $effService = $false
}

if ([string]::IsNullOrEmpty($cfgValues['listen']) -and
    [string]::IsNullOrEmpty($cfgValues['console']) -and
    [string]::IsNullOrEmpty($cfgValues['mqtt'])) {
    $cfgValues['listen'] = $script:DefaultListenAddr
}

if ($effDryRun) {
    Write-InstallLog '[dry-run] install plan:'
    Write-InstallLog "  platform:      $targetPlatform"
    if (-not [string]::IsNullOrEmpty($effArchive)) {
        Write-InstallLog "  source:        local archive $effArchive"
    } else {
        Write-InstallLog "  source:        $effBaseUrl (version=$effVersion)"
        if ($effInsecure) {
            Write-InstallLog '  https verify:  disabled (-Insecure)'
        }
        if ($effSkipVerify) {
            Write-InstallLog '  verify:        skipped (-SkipVerify)'
        } else {
            Write-InstallLog '  verify:        SHA256SUMS.txt'
        }
    }
    Write-InstallLog "  tls variant:   $effTls"
    Write-InstallLog "  install agent: $effInstallAgent -> $agentPath"
    Write-InstallLog "  install cli:   $effInstallCli -> $cliPath"
    Write-InstallLog "  system PATH:   add=$effAddPath"
    if ($effInstallAgent) {
        if ((Test-Path -Path $effConfig) -and -not $effForceConfig) {
            Write-InstallLog "  config:        preserve existing $effConfig"
        } else {
            if (Test-Path -Path $effConfig) {
                Write-InstallLog "  backup:        ${effConfig}.bak.<YYYYMMDDHHMMSS>"
            }
            Write-InstallLog "  config:        write $effConfig"
            if (-not [string]::IsNullOrEmpty($cfgValues['token'])) {
                Write-InstallLog '    token       = <provided>'
            } elseif ((Test-Path -Path $effConfig) -and $effForceConfig -and $cfgSources['token'] -eq 0) {
                Write-InstallLog '    token       = <inherit from existing config or auto-generate 64-hex>'
            } else {
                Write-InstallLog '    token       = <auto-generated 64-hex>'
            }
            foreach ($key in $cfgValues.Keys) {
                if ($key -eq 'token') { continue }
                $val = $cfgValues[$key]
                if (-not [string]::IsNullOrEmpty($val)) {
                    if ($key -eq 'mqtt_pass') {
                        Write-InstallLog '    mqtt_pass   = <provided>'
                    } else {
                        Write-InstallLog "    $key = $val"
                    }
                }
            }
        }
        if ($effService) {
            Write-InstallLog "  service:       Windows Scheduled Task '$effServiceName' (NT AUTHORITY\SYSTEM, AtStartup)"
        } else {
            Write-InstallLog '  service:       disabled (-NoService)'
        }
    }
    return
}

# --- Privilege checks ---

if ($effService) {
    Confirm-Administrator -Reason "register and start Windows Scheduled Task '$effServiceName'"
}
if ($effAddPath) {
    Confirm-Administrator -Reason 'modify the system PATH environment variable'
}
if (-not (Test-DirectoryWritable -DirPath $effBinDir)) {
    Confirm-Administrator -Reason "install binaries into '$effBinDir'"
}
if ($effInstallAgent -and (-not (Test-Path -Path $effConfig) -or $effForceConfig)) {
    if (-not (Test-DirectoryWritable -DirPath (Split-Path -Path $effConfig -Parent))) {
        Confirm-Administrator -Reason "write configuration to '$effConfig'"
    }
    if ((Test-Path -Path $effConfig -PathType Leaf) -and -not (Test-FileReadWrite -Path $effConfig)) {
        Confirm-Administrator -Reason "overwrite configuration file '$effConfig'"
    }
}

# --- Download, verify, extract, and install ---

$tmpDir = Join-Path -Path ([System.IO.Path]::GetTempPath()) -ChildPath ("opslet-install-" + [Guid]::NewGuid().ToString('N'))
$extractDir = Join-Path -Path $tmpDir -ChildPath 'extract'
New-Item -Path $extractDir -ItemType Directory -Force | Out-Null

$generatedToken = ''
$configAction = ''

try {
    $archiveFile = $null
    if (-not [string]::IsNullOrEmpty($effArchive)) {
        $resolvedArchive = Resolve-NormalizedPath -PathValue $effArchive
        if (-not (Test-Path -Path $resolvedArchive -PathType Leaf)) {
            Exit-WithError "local archive not found: $resolvedArchive"
        }
        $archiveFile = $resolvedArchive
        Write-InstallWarnLog "installing from local archive ${archiveFile}; skipping remote SHA256SUMS.txt verification"
    } else {
        Invoke-EnableTls12
        $prevCertCallback = $null
        $changedCertCallback = $false
        $insecureCertCallback = $null
        if ($effInsecure) {
            Write-InstallWarnLog 'HTTPS certificate verification is disabled (-Insecure)'
            if ($PSVersionTable.PSVersion.Major -lt 6) {
                $insecureCertCallback = Get-InsecureCertValidationCallback
            }
        }
        try {
            if ($null -ne $insecureCertCallback) {
                $prevCertCallback = [Net.ServicePointManager]::ServerCertificateValidationCallback
                $changedCertCallback = $true
                [Net.ServicePointManager]::ServerCertificateValidationCallback = $insecureCertCallback
            }
            $resolvedVersion = $effVersion
            if ($effVersion -eq 'latest') {
                $resolvedVersion = Resolve-LatestVersion -ReleaseBaseUrl $effBaseUrl -Insecure $effInsecure
            }
            $archiveName = "opslet-${resolvedVersion}-${targetPlatform}.zip"
            $archiveUrl = "$effBaseUrl/download/$resolvedVersion/$archiveName"
            $sumsUrl = "$effBaseUrl/download/$resolvedVersion/SHA256SUMS.txt"
            $archiveFile = Join-Path -Path $tmpDir -ChildPath $archiveName
            $sumsFile = Join-Path -Path $tmpDir -ChildPath 'SHA256SUMS.txt'

            Write-InstallLog "downloading $archiveUrl"
            Invoke-FileDownload -Uri $archiveUrl -OutFile $archiveFile -Insecure $effInsecure

            if ($effSkipVerify) {
                Write-InstallWarnLog 'skipping SHA-256 verification (-SkipVerify)'
            } else {
                Write-InstallLog "downloading $sumsUrl"
                Invoke-FileDownload -Uri $sumsUrl -OutFile $sumsFile -Insecure $effInsecure
                Test-ArchiveChecksum -ArchiveFile $archiveFile -ArchiveName $archiveName -SumsFile $sumsFile
            }
        } finally {
            if ($changedCertCallback) {
                [Net.ServicePointManager]::ServerCertificateValidationCallback = $prevCertCallback
            }
        }
    }

    Write-InstallLog 'extracting archive'
    Expand-Archive -Path $archiveFile -DestinationPath $extractDir -Force

    if (-not (Test-Path -Path $effBinDir)) {
        New-Item -Path $effBinDir -ItemType Directory -Force | Out-Null
    }

    if ($effInstallAgent) {
        $agentMember = "opslet-${targetPlatform}-tls-${effTls}.exe"
        $agentSrc = Find-ArchiveMember -RootDir $extractDir -FileName $agentMember
        if ($null -eq $agentSrc) {
            Exit-WithError "expected agent binary '$agentMember' not found in archive"
        }

        Invoke-StopAgentProcess -TaskName $effServiceName -AgentExePath $agentPath
        Copy-Item -Path $agentSrc -Destination $agentPath -Force
        Write-InstallLog "installed opslet ($effTls) to $agentPath"
    }

    if ($effInstallCli) {
        $cliSrc = Find-ArchiveMember -RootDir $extractDir -FileName 'opsctl.exe'
        if ($null -eq $cliSrc) {
            Exit-WithError "expected CLI binary 'opsctl.exe' not found in archive"
        }
        Copy-Item -Path $cliSrc -Destination $cliPath -Force
        Write-InstallLog "installed opsctl to $cliPath"
    }

    if ($effAddPath) {
        Invoke-UpdateSystemPath -Dir $effBinDir -Action 'add'
    }

    if ($effInstallAgent) {
        if ((Test-Path -Path $effConfig) -and -not $effForceConfig) {
            $configAction = 'preserved'
            Write-InstallLog "preserving existing config file $effConfig (pass -UpdateConfig or -ForceConfig to modify)"
        } else {
            if (Test-Path -Path $effConfig -PathType Leaf) {
                if ($cfgSources['token'] -eq 0) {
                    if (Test-JsonConfigFile -Path $effConfig) {
                        Write-InstallWarnLog "existing config $effConfig is JSON; cannot inherit token automatically, generating a new random token"
                    } else {
                        $existingLines = [System.IO.File]::ReadAllLines($effConfig, [System.Text.Encoding]::UTF8)
                        $oldTok = Get-ConfigKvValue -Lines $existingLines -Key 'token'
                        if (-not [string]::IsNullOrEmpty($oldTok)) {
                            $cfgValues['token'] = $oldTok
                            Write-InstallLog "reusing existing token from $effConfig"
                        }
                    }
                }
                $null = Invoke-BackupConfig -Path $effConfig
            }
            if ([string]::IsNullOrEmpty($cfgValues['token'])) {
                $generatedToken = Get-RandomToken
                $cfgValues['token'] = $generatedToken
            }
            $entries = [ordered]@{}
            foreach ($key in $cfgValues.Keys) {
                $entries[$key] = $cfgValues[$key]
            }
            Write-OpsletConfig -Path $effConfig -Entries $entries
            $configAction = 'written'
            Write-InstallLog "wrote config file $effConfig"
        }

        if ($effService) {
            Invoke-RegisterAgentTask -TaskName $effServiceName -AgentExePath $agentPath -ConfigPath $effConfig
        }
    }
} finally {
    if (Test-Path -Path $tmpDir) {
        Remove-Item -Path $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

# --- Post-install verification & summary ---

if ($effInstallAgent) {
    $agentVer = Invoke-VersionProbe -ExePath $agentPath
    if (-not [string]::IsNullOrEmpty($agentVer)) {
        Write-InstallLog "agent version: $agentVer"
    }
}

if ($effInstallCli) {
    $cliVer = Invoke-VersionProbe -ExePath $cliPath
    if (-not [string]::IsNullOrEmpty($cliVer)) {
        Write-InstallLog "cli version:   $cliVer"
    }
}

Write-InstallLog 'installation complete'
if ($effInstallAgent) {
    Write-InstallLog "config path:   $effConfig ($configAction)"
    if ($effService) {
        Write-InstallLog "task cmds:     Get-ScheduledTask -TaskName '$effServiceName'; Start-ScheduledTask -TaskName '$effServiceName'; Stop-ScheduledTask -TaskName '$effServiceName'"
    }
    if (-not [string]::IsNullOrEmpty($generatedToken)) {
        [Console]::Out.WriteLine('')
        Write-InstallLog "generated random token (saved to ${effConfig}, shown once):"
        [Console]::Out.WriteLine("  $generatedToken")
    }
}
