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
                               old config as <config>.bak.<YYYYMMDDHHMMSS>, and restart service;
                               env: OPSLET_INSTALL_UPDATE_CONFIG, default: 0)
  -Unset <keys>                With -UpdateConfig, remove comma-separated config keys or array
                               (e.g. -Unset listen,cors_origin; env: OPSLET_INSTALL_UNSET)
  -ForceConfig                 Overwrite existing config file after backing it up; preserves existing
                               token when -Token/OPSLET_TOKEN is not passed
                               (env: OPSLET_INSTALL_FORCE_CONFIG, default: 0)
  -Service / -NoService        Register and start Windows Service (or restart on -UpdateConfig;
                               env: OPSLET_INSTALL_SERVICE, default: 1 when installing agent or
                               updating config, 0 otherwise)
  -ServiceName <name>          Windows Service name (env: OPSLET_INSTALL_SERVICE_NAME, default: opslet)
  -BaseUrl <url>               Release base URL (env: OPSLET_INSTALL_BASE_URL,
                               default: https://github.com/opslet/opslet/releases)
  -Archive <path>              Install offline from a local .zip release archive (env: OPSLET_INSTALL_ARCHIVE)
  -SkipVerify                  Skip SHA-256 verification (env: OPSLET_INSTALL_SKIP_VERIFY, default: 0)
  -Insecure                    Skip HTTPS certificate verification when downloading release files;
                               does not set agent tls_insecure (env: OPSLET_INSTALL_INSECURE, default: 0)
  -AddPath / -NoPath           Add BinDir to system PATH (env: OPSLET_INSTALL_ADD_PATH, default: 1)
  -Uninstall                   Uninstall Windows Service (and any legacy Scheduled Task) and binaries
                               (env: OPSLET_INSTALL_UNINSTALL, default: 0)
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

function Test-HttpUrl {
    param(
        [string]$Name,
        [string]$Value
    )
    $uri = $null
    if (-not [Uri]::TryCreate($Value, [UriKind]::Absolute, [ref]$uri)) {
        Exit-WithError "invalid ${Name}: '${Value}' (must be a valid http:// or https:// URL)"
    }
    if ($uri.Scheme -notin @('http', 'https') -or [string]::IsNullOrWhiteSpace($uri.Host)) {
        Exit-WithError "invalid ${Name}: '${Value}' (must start with http:// or https:// with a valid host)"
    }
    if (-not [string]::IsNullOrEmpty($uri.Query) -or -not [string]::IsNullOrEmpty($uri.Fragment) -or $Value -match '[\s\?#]') {
        Exit-WithError "invalid ${Name}: '${Value}' (must not contain whitespace, query, or fragment)"
    }
}

function Test-VersionTag {
    param(
        [string]$Name,
        [string]$Value
    )
    if ([string]::IsNullOrWhiteSpace($Value)) {
        Exit-WithError "$Name must not be empty"
    }
    if ($Value -notmatch '^[A-Za-z0-9][A-Za-z0-9._+-]*\z' -or $Value.Contains('..')) {
        Exit-WithError "invalid ${Name}: '${Value}' (allowed: A-Za-z0-9._+-; must not start with '.' or '-' or contain '..')"
    }
}

function Test-SafePathValue {
    param(
        [string]$Name,
        [string]$Value,
        [switch]$DisallowTrailingBackslash
    )
    if ([string]::IsNullOrWhiteSpace($Value)) {
        Exit-WithError "$Name must not be empty"
    }
    Test-NoCrLf -Name $Name -Value $Value
    if ($Value.Contains('"')) {
        Exit-WithError "value for $Name must not contain double quotes"
    }
    if ($DisallowTrailingBackslash -and $Value.EndsWith('\')) {
        Exit-WithError "value for $Name must not end with a backslash"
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
    if ([string]::IsNullOrWhiteSpace($Name) -or
        $Name.Length -gt 256 -or
        $Name -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]*$') {
        Exit-WithError "invalid service name: '$Name' (must be 1..256 chars matching ^[A-Za-z0-9][A-Za-z0-9._-]*$)"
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
    foreach ($line in (Get-Content -LiteralPath $SumsFile)) {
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

    $actual = (Get-FileHash -LiteralPath $ArchiveFile -Algorithm SHA256).Hash.ToLowerInvariant()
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
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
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
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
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

function Test-IsDefaultConfigDir {
    param([string]$DirPath)
    if ([string]::IsNullOrWhiteSpace($DirPath) -or [string]::IsNullOrWhiteSpace($env:ProgramData)) {
        return $false
    }
    $defaultDir = [System.IO.Path]::GetFullPath((Join-Path -Path $env:ProgramData -ChildPath 'opslet')).TrimEnd('\')
    $normDir = [System.IO.Path]::GetFullPath($DirPath).TrimEnd('\')
    return $normDir.Equals($defaultDir, [System.StringComparison]::OrdinalIgnoreCase)
}

function Get-ServiceAccountSid {
    param([string]$ServiceName)
    if ([string]::IsNullOrWhiteSpace($ServiceName)) {
        return $null
    }
    $subKey = "SYSTEM\CurrentControlSet\Services\$ServiceName"
    $regKey = $null
    try {
        $regKey = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($subKey, $false)
        if ($null -eq $regKey) {
            return $null
        }
        $objName = [string]$regKey.GetValue('ObjectName', '')
        if ([string]::IsNullOrWhiteSpace($objName)) {
            return $null
        }
        $acct = $objName.Trim()
        $acctLower = $acct.ToLowerInvariant()
        if ($acctLower -in @('localsystem', 'nt authority\localsystem', 'nt authority\system')) {
            return $null
        }
        if ($acctLower -in @('localservice', 'nt authority\localservice', 'nt authority\local service')) {
            return (New-Object System.Security.Principal.SecurityIdentifier(
                [System.Security.Principal.WellKnownSidType]::LocalServiceSid, $null
            ))
        }
        if ($acctLower -in @('networkservice', 'nt authority\networkservice', 'nt authority\network service')) {
            return (New-Object System.Security.Principal.SecurityIdentifier(
                [System.Security.Principal.WellKnownSidType]::NetworkServiceSid, $null
            ))
        }
        if ($acct.StartsWith('.\')) {
            $acct = "$($env:COMPUTERNAME)\$($acct.Substring(2))"
        }
        $ntAccount = New-Object System.Security.Principal.NTAccount($acct)
        return $ntAccount.Translate([System.Security.Principal.SecurityIdentifier])
    } catch {
        Write-InstallWarnLog "could not resolve service logon account SID for '$ServiceName': $($_.Exception.Message)"
        return $null
    } finally {
        if ($null -ne $regKey) {
            $regKey.Dispose()
        }
    }
}

function Get-RestrictedAdminSidList {
    $sids = New-Object System.Collections.Generic.List[System.Security.Principal.SecurityIdentifier]
    $systemSid = New-Object System.Security.Principal.SecurityIdentifier(
        [System.Security.Principal.WellKnownSidType]::LocalSystemSid, $null
    )
    $adminsSid = New-Object System.Security.Principal.SecurityIdentifier(
        [System.Security.Principal.WellKnownSidType]::BuiltinAdministratorsSid, $null
    )
    $sids.Add($systemSid)
    $sids.Add($adminsSid)
    if (-not (Test-IsAdministrator)) {
        $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
        try {
            $currentSid = $identity.User
            if ($null -ne $currentSid -and -not $sids.Contains($currentSid)) {
                $sids.Add($currentSid)
            }
        } finally {
            $identity.Dispose()
        }
    }
    return ,$sids
}

function Protect-OpsletDirectoryAcl {
    param(
        [string]$Path,
        [System.Security.Principal.SecurityIdentifier]$ServiceAccountSid = $null
    )
    if ([string]::IsNullOrWhiteSpace($Path) -or -not (Test-Path -LiteralPath $Path -PathType Container)) {
        return
    }
    $item = Get-Item -LiteralPath $Path -Force
    if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        Write-InstallWarnLog "skipping ACL hardening on reparse point directory: $Path"
        return
    }

    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)

    $inheritFlags = ([System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit)
    $adminSids = Get-RestrictedAdminSidList
    foreach ($sid in $adminSids) {
        $rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
            $sid,
            [System.Security.AccessControl.FileSystemRights]::FullControl,
            $inheritFlags,
            [System.Security.AccessControl.PropagationFlags]::None,
            [System.Security.AccessControl.AccessControlType]::Allow
        )
        $acl.AddAccessRule($rule)
    }

    if ($null -ne $ServiceAccountSid -and -not $adminSids.Contains($ServiceAccountSid)) {
        # Grant non-inheriting directory traversal/read so a custom service account
        # can open opslet.conf without gaining read access to .bak.* backups.
        $svcRule = New-Object System.Security.AccessControl.FileSystemAccessRule(
            $ServiceAccountSid,
            [System.Security.AccessControl.FileSystemRights]::ReadAndExecute,
            [System.Security.AccessControl.InheritanceFlags]::None,
            [System.Security.AccessControl.PropagationFlags]::None,
            [System.Security.AccessControl.AccessControlType]::Allow
        )
        $acl.AddAccessRule($svcRule)
    }

    Set-Acl -LiteralPath $Path -AclObject $acl
}

function Protect-OpsletFileAcl {
    param(
        [string]$Path,
        [System.Security.Principal.SecurityIdentifier]$ServiceAccountSid = $null
    )
    if ([string]::IsNullOrWhiteSpace($Path) -or -not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        return
    }
    $item = Get-Item -LiteralPath $Path -Force
    if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        Write-InstallWarnLog "skipping ACL hardening on reparse point file: $Path"
        return
    }

    $acl = New-Object System.Security.AccessControl.FileSecurity
    $acl.SetAccessRuleProtection($true, $false)

    $adminSids = Get-RestrictedAdminSidList
    foreach ($sid in $adminSids) {
        $rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
            $sid,
            [System.Security.AccessControl.FileSystemRights]::FullControl,
            [System.Security.AccessControl.InheritanceFlags]::None,
            [System.Security.AccessControl.PropagationFlags]::None,
            [System.Security.AccessControl.AccessControlType]::Allow
        )
        $acl.AddAccessRule($rule)
    }

    if ($null -ne $ServiceAccountSid -and -not $adminSids.Contains($ServiceAccountSid)) {
        $svcRule = New-Object System.Security.AccessControl.FileSystemAccessRule(
            $ServiceAccountSid,
            [System.Security.AccessControl.FileSystemRights]::Read,
            [System.Security.AccessControl.InheritanceFlags]::None,
            [System.Security.AccessControl.PropagationFlags]::None,
            [System.Security.AccessControl.AccessControlType]::Allow
        )
        $acl.AddAccessRule($svcRule)
    }

    Set-Acl -LiteralPath $Path -AclObject $acl
}

function Protect-ExistingConfigBackup {
    param([string]$ConfigPath)
    $cfgDir = Split-Path -Path $ConfigPath -Parent
    $cfgName = Split-Path -Path $ConfigPath -Leaf
    if ([string]::IsNullOrWhiteSpace($cfgDir) -or -not (Test-Path -LiteralPath $cfgDir -PathType Container)) {
        return
    }
    $backups = Get-ChildItem -LiteralPath $cfgDir -Filter "${cfgName}.bak.*" -File -Force -ErrorAction SilentlyContinue
    if ($null -ne $backups) {
        foreach ($bak in $backups) {
            Protect-OpsletFileAcl -Path $bak.FullName
        }
    }
}

function Invoke-BackupConfig {
    param([string]$Path)
    $rawBytes = [System.IO.File]::ReadAllBytes($Path)
    $stamp = (Get-Date).ToString('yyyyMMddHHmmss')
    $base = "${Path}.bak.${stamp}"
    $backupPath = $base
    $idx = 0
    $fs = $null
    while ($null -eq $fs) {
        try {
            $fs = [System.IO.File]::Open($backupPath, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
        } catch [System.IO.IOException] {
            if (-not (Test-Path -LiteralPath $backupPath)) {
                Exit-WithError "failed to create config backup ${backupPath}: $($_.Exception.Message)"
            }
            $idx++
            $backupPath = "${base}.${idx}"
        }
    }

    try {
        try {
            Protect-OpsletFileAcl -Path $backupPath
            if ($rawBytes.Length -gt 0) {
                $fs.Write($rawBytes, 0, $rawBytes.Length)
            }
            $fs.Flush()
        } finally {
            if ($null -ne $fs) {
                $fs.Dispose()
                $fs = $null
            }
        }
    } catch {
        Remove-Item -LiteralPath $backupPath -Force -ErrorAction SilentlyContinue
        throw
    }

    Write-InstallLog "backed up existing config to $backupPath"
    return $backupPath
}

function Write-ConfigText {
    param(
        [string]$Path,
        [string[]]$Lines,
        [System.Security.Principal.SecurityIdentifier]$ServiceAccountSid = $null
    )
    $parent = Split-Path -Path $Path -Parent
    if (-not [string]::IsNullOrEmpty($parent)) {
        $createdParent = $false
        if (-not (Test-Path -LiteralPath $parent)) {
            [System.IO.Directory]::CreateDirectory($parent) | Out-Null
            $createdParent = $true
        }
        if ($createdParent -or (Test-IsDefaultConfigDir -DirPath $parent)) {
            Protect-OpsletDirectoryAcl -Path $parent -ServiceAccountSid $ServiceAccountSid
        }
    }
    $content = ($Lines -join "`r`n") + "`r`n"
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    $contentBytes = $utf8NoBom.GetBytes($content)

    $tmpPath = "${Path}.tmp." + [Guid]::NewGuid().ToString('N')
    $fs = [System.IO.File]::Open($tmpPath, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
    try {
        try {
            Protect-OpsletFileAcl -Path $tmpPath -ServiceAccountSid $ServiceAccountSid
            if ($contentBytes.Length -gt 0) {
                $fs.Write($contentBytes, 0, $contentBytes.Length)
            }
            $fs.Flush()
        } finally {
            if ($null -ne $fs) {
                $fs.Dispose()
                $fs = $null
            }
        }
        if (Test-Path -LiteralPath $Path -PathType Leaf) {
            Protect-OpsletFileAcl -Path $Path -ServiceAccountSid $ServiceAccountSid
            [System.IO.File]::Replace($tmpPath, $Path, [NullString]::Value)
        } else {
            [System.IO.File]::Move($tmpPath, $Path)
        }
        Protect-OpsletFileAcl -Path $Path -ServiceAccountSid $ServiceAccountSid
    } catch {
        Remove-Item -LiteralPath $tmpPath -Force -ErrorAction SilentlyContinue
        throw
    }
}

function Write-OpsletConfig {
    param(
        [string]$Path,
        [System.Collections.Specialized.OrderedDictionary]$Entries,
        [System.Security.Principal.SecurityIdentifier]$ServiceAccountSid = $null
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
    Write-ConfigText -Path $Path -Lines $lines.ToArray() -ServiceAccountSid $ServiceAccountSid
}

function Find-ArchiveMember {
    param(
        [string]$RootDir,
        [string]$FileName
    )
    $direct = Join-Path -Path $RootDir -ChildPath $FileName
    if (Test-Path -LiteralPath $direct -PathType Leaf) {
        return $direct
    }
    $found = Get-ChildItem -LiteralPath $RootDir -Filter $FileName -File -Recurse | Select-Object -First 1
    if ($null -ne $found) {
        return $found.FullName
    }
    return $null
}

function ConvertTo-Win32ArgString {
    param([string]$Value)
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('"')
    $backslashes = 0
    for ($i = 0; $i -lt $Value.Length; $i++) {
        $ch = $Value[$i]
        if ($ch -eq '\') {
            $backslashes++
        } elseif ($ch -eq '"') {
            if ($backslashes -gt 0) {
                [void]$sb.Append([char]'\', $backslashes * 2)
                $backslashes = 0
            }
            [void]$sb.Append('\"')
        } else {
            if ($backslashes -gt 0) {
                [void]$sb.Append([char]'\', $backslashes)
                $backslashes = 0
            }
            [void]$sb.Append($ch)
        }
    }
    if ($backslashes -gt 0) {
        [void]$sb.Append([char]'\', $backslashes * 2)
    }
    [void]$sb.Append('"')
    return $sb.ToString()
}

function Invoke-ScCommand {
    param(
        [string]$Arguments,
        [int]$TimeoutMs = 30000
    )
    $scExe = Join-Path -Path (Join-Path -Path $env:SystemRoot -ChildPath 'System32') -ChildPath 'sc.exe'
    $proc = $null
    try {
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = $scExe
        $psi.Arguments = $Arguments
        $psi.UseShellExecute = $false
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $psi.CreateNoWindow = $true
        $proc = [System.Diagnostics.Process]::Start($psi)
        $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
        $stderrTask = $proc.StandardError.ReadToEndAsync()
        if (-not $proc.WaitForExit($TimeoutMs)) {
            try {
                $proc.Kill()
            } catch {
                Write-InstallWarnLog "failed killing timed-out sc.exe process: $($_.Exception.Message)"
            }
            Exit-WithError "sc.exe timed out after ${TimeoutMs}ms: $Arguments"
        }
        $null = $stdoutTask.Wait(2000)
        $null = $stderrTask.Wait(2000)
        $stdout = if ($stdoutTask.Status -eq [System.Threading.Tasks.TaskStatus]::RanToCompletion) { $stdoutTask.Result } else { '' }
        $stderr = if ($stderrTask.Status -eq [System.Threading.Tasks.TaskStatus]::RanToCompletion) { $stderrTask.Result } else { '' }
        return @{
            ExitCode = $proc.ExitCode
            StdOut   = if ($null -ne $stdout) { $stdout.Trim() } else { '' }
            StdErr   = if ($null -ne $stderr) { $stderr.Trim() } else { '' }
        }
    } finally {
        if ($null -ne $proc) {
            $proc.Dispose()
        }
    }
}

function Get-OpsletService {
    param([string]$Name)
    return Get-Service -Name $Name -ErrorAction SilentlyContinue
}

function Get-ServiceImagePath {
    param([string]$Name)
    $subKey = "SYSTEM\CurrentControlSet\Services\$Name"
    $regKey = $null
    try {
        $regKey = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($subKey, $false)
        if ($null -eq $regKey) {
            return ''
        }
        $imagePath = [string]$regKey.GetValue('ImagePath', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        if ([string]::IsNullOrWhiteSpace($imagePath)) {
            return ''
        }
        return $imagePath.Trim()
    } catch {
        return ''
    } finally {
        if ($null -ne $regKey) {
            $regKey.Dispose()
        }
    }
}

function Get-ServiceExecutablePath {
    param(
        [string]$Name,
        [string]$FallbackPath = ''
    )
    $subKey = "SYSTEM\CurrentControlSet\Services\$Name"
    $regKey = $null
    try {
        $regKey = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($subKey, $false)
        if ($null -eq $regKey) {
            return $FallbackPath
        }
        $imagePath = [string]$regKey.GetValue('ImagePath', '')
        if ([string]::IsNullOrWhiteSpace($imagePath)) {
            return $FallbackPath
        }
        $trimmed = $imagePath.Trim()
        if ($trimmed.StartsWith('"')) {
            $endQuote = $trimmed.IndexOf('"', 1)
            if ($endQuote -gt 1) {
                return $trimmed.Substring(1, $endQuote - 1)
            }
        }
        $firstSpace = $trimmed.IndexOf(' ')
        if ($firstSpace -gt 0) {
            return $trimmed.Substring(0, $firstSpace)
        }
        return $trimmed
    } catch {
        return $FallbackPath
    } finally {
        if ($null -ne $regKey) {
            $regKey.Dispose()
        }
    }
}

function Test-AgentWinServiceSupport {
    param([string]$ExePath)
    $proc = $null
    try {
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = $ExePath
        $psi.Arguments = '--help'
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
        $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
        $stderrTask = $proc.StandardError.ReadToEndAsync()
        if ($proc.WaitForExit(5000)) {
            $null = $stdoutTask.Wait(1000)
            $null = $stderrTask.Wait(1000)
            $stdout = if ($stdoutTask.Status -eq [System.Threading.Tasks.TaskStatus]::RanToCompletion) { $stdoutTask.Result } else { '' }
            if ($proc.ExitCode -eq 0 -and -not [string]::IsNullOrEmpty($stdout)) {
                return ($stdout -match '(?m)(?:^|\s)--win-service(?:\s|$)')
            }
        } else {
            try {
                $proc.Kill()
            } catch {
                Write-InstallWarnLog "failed killing timed-out probe process for ${ExePath}: $($_.Exception.Message)"
            }
            Write-InstallWarnLog "timed out probing --win-service support on $ExePath"
        }
    } catch {
        Write-InstallWarnLog "failed probing --win-service support on ${ExePath}: $($_.Exception.Message)"
    } finally {
        if ($null -ne $proc) {
            $proc.Dispose()
        }
    }
    return $false
}

# Backward-compatibility helper for migrating from legacy Scheduled Task hosting;
# planned for removal in a future release.
function Get-LegacyScheduledTask {
    param([string]$TaskName)
    if ($null -eq (Get-Command -Name 'Get-ScheduledTask' -ErrorAction SilentlyContinue)) {
        return $null
    }
    try {
        return (Get-ScheduledTask -TaskName $TaskName -TaskPath '\' -ErrorAction SilentlyContinue | Select-Object -First 1)
    } catch {
        return $null
    }
}

# Backward-compatibility cleanup for legacy Scheduled Task hosting;
# planned for removal in a future release.
function Invoke-RemoveLegacyScheduledTask {
    param(
        [string]$TaskName,
        [string]$Reason
    )
    $legacyTask = Get-LegacyScheduledTask -TaskName $TaskName
    if ($null -eq $legacyTask) {
        return $false
    }
    try {
        Stop-ScheduledTask -TaskName $TaskName -TaskPath '\' -ErrorAction SilentlyContinue
    } catch {
        Write-InstallWarnLog "could not stop legacy Scheduled Task '${TaskName}': $($_.Exception.Message)"
    }
    Unregister-ScheduledTask -TaskName $TaskName -TaskPath '\' -Confirm:$false -ErrorAction Stop
    Write-InstallLog "removed legacy Windows Scheduled Task '$TaskName' ($Reason; backward-compatibility cleanup, planned for removal in a future release)"
    return $true
}

function Invoke-StopAgentProcessByPath {
    param([string[]]$CandidatePaths)
    $normTargets = New-Object System.Collections.Generic.HashSet[string]
    foreach ($p in $CandidatePaths) {
        if ([string]::IsNullOrWhiteSpace($p)) {
            continue
        }
        try {
            $null = $normTargets.Add([System.IO.Path]::GetFullPath($p).ToLowerInvariant())
        } catch {
            $null = $normTargets.Add($p.ToLowerInvariant())
        }
    }
    if ($normTargets.Count -eq 0) {
        return
    }

    $procs = Get-Process -Name 'opslet' -ErrorAction SilentlyContinue
    foreach ($proc in $procs) {
        try {
            $procPath = $null
            try {
                $procPath = $proc.Path
            } catch {
                $procPath = $null
            }
            if ([string]::IsNullOrWhiteSpace($procPath)) {
                continue
            }
            $normProcPath = $null
            try {
                $normProcPath = [System.IO.Path]::GetFullPath($procPath).ToLowerInvariant()
            } catch {
                $normProcPath = $procPath.ToLowerInvariant()
            }
            if (-not $normTargets.Contains($normProcPath)) {
                continue
            }
            try {
                if ($proc.WaitForExit(1500)) {
                    continue
                }
            } catch {
                Write-InstallWarnLog "failed waiting for PID $($proc.Id): $($_.Exception.Message)"
            }
            Write-InstallLog "stopping running opslet process (PID $($proc.Id))"
            try {
                Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
                $proc.WaitForExit(5000) | Out-Null
            } catch {
                Write-InstallWarnLog "failed waiting for PID $($proc.Id): $($_.Exception.Message)"
            }
        } finally {
            $proc.Dispose()
        }
    }
}

function Invoke-StopOpsletServiceAndProcess {
    param(
        [string]$ServiceName,
        [string]$AgentExePath,
        [bool]$TouchService = $true
    )
    $candidatePaths = New-Object System.Collections.Generic.List[string]
    if (-not [string]::IsNullOrWhiteSpace($AgentExePath)) {
        $candidatePaths.Add($AgentExePath)
    }

    if ($TouchService) {
        $svc = Get-OpsletService -Name $ServiceName
        if ($null -ne $svc) {
            try {
                $svcExe = Get-ServiceExecutablePath -Name $ServiceName -FallbackPath ''
                if (-not [string]::IsNullOrWhiteSpace($svcExe)) {
                    $candidatePaths.Add($svcExe)
                }
                if ($svc.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Stopped) {
                    Write-InstallLog "stopping Windows Service '$ServiceName'"
                    try {
                        if ($svc.Status -ne [System.ServiceProcess.ServiceControllerStatus]::StopPending) {
                            $svc.Stop()
                        }
                        $svc.WaitForStatus(
                            [System.ServiceProcess.ServiceControllerStatus]::Stopped,
                            [TimeSpan]::FromSeconds(15)
                        )
                    } catch {
                        Write-InstallWarnLog "could not stop Windows Service '${ServiceName}' cleanly: $($_.Exception.Message)"
                    }
                }
            } finally {
                $svc.Dispose()
            }
        }
    }

    Invoke-StopAgentProcessByPath -CandidatePaths $candidatePaths.ToArray()
}

function Invoke-CopyFileWithRetry {
    param(
        [string]$SourcePath,
        [string]$DestinationPath,
        [int]$MaxAttempts = 4,
        [int]$DelayMs = 500
    )
    for ($attempt = 1; $attempt -le $MaxAttempts; $attempt++) {
        try {
            if (Test-Path -LiteralPath $DestinationPath -PathType Leaf) {
                $dstAttr = [System.IO.File]::GetAttributes($DestinationPath)
                if (($dstAttr -band [System.IO.FileAttributes]::ReadOnly) -ne 0) {
                    [System.IO.File]::SetAttributes($DestinationPath, ($dstAttr -band (-bnot [System.IO.FileAttributes]::ReadOnly)))
                }
            }
            [System.IO.File]::Copy($SourcePath, $DestinationPath, $true)
            return
        } catch {
            if ($attempt -ge $MaxAttempts) {
                throw
            }
            Start-Sleep -Milliseconds $DelayMs
        }
    }
}

function Invoke-StartOpsletService {
    param(
        [string]$ServiceName,
        [string]$AgentExePath,
        [string]$ConfigPath
    )
    $svc = Get-OpsletService -Name $ServiceName
    if ($null -eq $svc) {
        Write-InstallWarnLog "Windows Service '$ServiceName' not found; inspect Application Event Log or test foreground with: `"$AgentExePath`" -c `"$ConfigPath`""
        return $false
    }
    try {
        if ($svc.Status -eq [System.ServiceProcess.ServiceControllerStatus]::StopPending) {
            try {
                $svc.WaitForStatus(
                    [System.ServiceProcess.ServiceControllerStatus]::Stopped,
                    [TimeSpan]::FromSeconds(5)
                )
            } catch {
                Write-InstallWarnLog "Windows Service '${ServiceName}' remained in StopPending before restart: $($_.Exception.Message)"
            }
            $svc.Refresh()
        }
        if ($svc.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Running) {
            if ($svc.Status -ne [System.ServiceProcess.ServiceControllerStatus]::StartPending) {
                $svc.Start()
            }
            $svc.WaitForStatus(
                [System.ServiceProcess.ServiceControllerStatus]::Running,
                [TimeSpan]::FromSeconds(15)
            )
        }
        Start-Sleep -Seconds 1
        $svc.Refresh()
        if ($svc.Status -eq [System.ServiceProcess.ServiceControllerStatus]::Running) {
            Write-InstallLog "Windows Service '$ServiceName' is running"
            return $true
        }
        Write-InstallWarnLog "Windows Service '$ServiceName' is in state '$($svc.Status)' after startup; check Application Event Log (Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'opslet' } -MaxEvents 20) or test foreground with: `"$AgentExePath`" -c `"$ConfigPath`""
        return $false
    } catch {
        Write-InstallWarnLog "failed to start Windows Service '${ServiceName}': $($_.Exception.Message); check Application Event Log (Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'opslet' } -MaxEvents 20) or test foreground with: `"$AgentExePath`" -c `"$ConfigPath`""
        return $false
    } finally {
        $svc.Dispose()
    }
}

function Invoke-RestartAgentService {
    param(
        [string]$ServiceName,
        [string]$AgentExePath,
        [string]$ConfigPath
    )
    $existingSvc = Get-OpsletService -Name $ServiceName
    if ($null -eq $existingSvc) {
        $legacyTask = Get-LegacyScheduledTask -TaskName $ServiceName
        if ($null -ne $legacyTask) {
            Write-InstallWarnLog "Windows Service '$ServiceName' not found, but legacy Scheduled Task '$ServiceName' is still registered; rerun install.ps1 to upgrade opslet.exe and migrate to Windows Service, or restart the legacy task manually"
        } else {
            Write-InstallWarnLog "Windows Service '$ServiceName' not found; restart opslet manually"
        }
        return
    }
    $existingSvc.Dispose()

    $resolvedExe = Get-ServiceExecutablePath -Name $ServiceName -FallbackPath $AgentExePath
    Invoke-StopOpsletServiceAndProcess -ServiceName $ServiceName -AgentExePath $resolvedExe -TouchService $true
    $null = Invoke-StartOpsletService -ServiceName $ServiceName -AgentExePath $resolvedExe -ConfigPath $ConfigPath
}

function Invoke-RegisterAgentService {
    param(
        [string]$ServiceName,
        [string]$AgentExePath,
        [string]$ConfigPath,
        [bool]$RequireRunning = $false
    )
    $binCmd = "`"$AgentExePath`" --win-service -c `"$ConfigPath`""
    $escapedBinPath = ConvertTo-Win32ArgString -Value $binCmd
    $escapedDisplay = ConvertTo-Win32ArgString -Value $ServiceName

    $existingSvc = Get-OpsletService -Name $ServiceName
    $svcExists = ($null -ne $existingSvc)
    if ($svcExists) {
        $existingSvc.Dispose()
    }

    if (-not $svcExists) {
        $res = Invoke-ScCommand -Arguments "create $ServiceName type= own start= auto depend= Tcpip obj= LocalSystem DisplayName= $escapedDisplay binPath= $escapedBinPath"
        if ($res.ExitCode -eq 1072) {
            Exit-WithError "Windows Service '$ServiceName' is marked for deletion (error 1072); close Services (services.msc) or other management tools and retry"
        }
        if ($res.ExitCode -ne 0) {
            $detail = if (-not [string]::IsNullOrEmpty($res.StdErr)) { $res.StdErr } else { $res.StdOut }
            Exit-WithError "failed to create Windows Service '$ServiceName' (exit $($res.ExitCode)): $detail"
        }
        Write-InstallLog "created Windows Service '$ServiceName'"
    } else {
        # Update existing service in-place without deleting to avoid DELETE_PENDING (error 1072)
        # and preserve any custom service logon account configured by the administrator.
        $res = Invoke-ScCommand -Arguments "config $ServiceName type= own start= auto depend= Tcpip DisplayName= $escapedDisplay binPath= $escapedBinPath"
        if ($res.ExitCode -eq 1072) {
            Exit-WithError "Windows Service '$ServiceName' is marked for deletion (error 1072); close Services (services.msc) or other management tools and retry"
        }
        if ($res.ExitCode -ne 0) {
            $detail = if (-not [string]::IsNullOrEmpty($res.StdErr)) { $res.StdErr } else { $res.StdOut }
            Exit-WithError "failed to update Windows Service '$ServiceName' (exit $($res.ExitCode)): $detail"
        }
        Write-InstallLog "updated Windows Service '$ServiceName'"
    }

    $descRes = Invoke-ScCommand -Arguments "description $ServiceName `"opslet remote agent`""
    if ($descRes.ExitCode -ne 0) {
        Write-InstallWarnLog "failed to set description for Windows Service '$ServiceName' (exit $($descRes.ExitCode))"
    }

    $failRes = Invoke-ScCommand -Arguments "failure $ServiceName reset= 86400 actions= restart/5000/restart/15000/restart/60000"
    if ($failRes.ExitCode -ne 0) {
        Write-InstallWarnLog "failed to configure failure recovery for Windows Service '$ServiceName' (exit $($failRes.ExitCode))"
    }

    $flagRes = Invoke-ScCommand -Arguments "failureflag $ServiceName 1"
    if ($flagRes.ExitCode -ne 0) {
        Write-InstallWarnLog "failed to enable non-zero exit recovery (failureflag) for Windows Service '$ServiceName' (exit $($flagRes.ExitCode))"
    }

    $started = Invoke-StartOpsletService -ServiceName $ServiceName -AgentExePath $AgentExePath -ConfigPath $ConfigPath
    if ($RequireRunning -and -not $started) {
        Exit-WithError "Windows Service '$ServiceName' failed to start after upgrade"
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
        $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
        $stderrTask = $proc.StandardError.ReadToEndAsync()
        if ($proc.WaitForExit(5000)) {
            $null = $stdoutTask.Wait(1000)
            $null = $stderrTask.Wait(1000)
            $stdout = if ($stdoutTask.Status -eq [System.Threading.Tasks.TaskStatus]::RanToCompletion -and $null -ne $stdoutTask.Result) {
                $stdoutTask.Result.Trim()
            } else {
                ''
            }
            if ($proc.ExitCode -eq 0 -and -not [string]::IsNullOrEmpty($stdout)) {
                return $stdout
            }
        } else {
            try {
                $proc.Kill()
            } catch {
                Write-InstallWarnLog "failed killing timed-out version probe for ${ExePath}: $($_.Exception.Message)"
            }
            Write-InstallWarnLog "version check timed out for $ExePath"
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
    while (-not [string]::IsNullOrEmpty($probe) -and -not (Test-Path -LiteralPath $probe -PathType Container)) {
        $probe = Split-Path -Path $probe -Parent
    }
    if ([string]::IsNullOrEmpty($probe)) {
        return $false
    }
    $testFile = Join-Path -Path $probe -ChildPath (".opslet-write-test-" + [Guid]::NewGuid().ToString('N'))
    try {
        [System.IO.File]::WriteAllText($testFile, '')
        Remove-Item -LiteralPath $testFile -Force -ErrorAction SilentlyContinue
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
Test-SafePathValue -Name '-Config' -Value $effConfig -DisallowTrailingBackslash
$effBinDir = Resolve-NormalizedPath -PathValue $effBinDir
$effConfig = Resolve-NormalizedPath -PathValue $effConfig
Test-SafePathValue -Name '-Config' -Value $effConfig -DisallowTrailingBackslash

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
        Write-InstallLog "  service name: $effServiceName (Windows Service)"
        Write-InstallLog "  legacy task:  remove root Scheduled Task '$effServiceName' if present (backward-compatibility cleanup)"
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

    $existingSvc = Get-OpsletService -Name $effServiceName
    $hasExistingSvc = ($null -ne $existingSvc)
    if ($hasExistingSvc) {
        $existingSvc.Dispose()
    }
    $legacyTask = Get-LegacyScheduledTask -TaskName $effServiceName
    $hasLegacyTask = ($null -ne $legacyTask)

    if ($hasExistingSvc -and $hasLegacyTask) {
        Confirm-Administrator -Reason "remove Windows Service and legacy Scheduled Task '$effServiceName'"
    } elseif ($hasExistingSvc) {
        Confirm-Administrator -Reason "remove Windows Service '$effServiceName'"
    } elseif ($hasLegacyTask) {
        Confirm-Administrator -Reason "remove legacy Scheduled Task '$effServiceName'"
    }

    if ($hasExistingSvc) {
        Invoke-StopOpsletServiceAndProcess -ServiceName $effServiceName -AgentExePath $agentPath -TouchService $true
        $delRes = Invoke-ScCommand -Arguments "delete $effServiceName"
        if ($delRes.ExitCode -eq 1072) {
            Write-InstallWarnLog "Windows Service '$effServiceName' is marked for deletion (error 1072); close Services (services.msc) or other management tools to finish removal"
        } elseif ($delRes.ExitCode -ne 0) {
            $detail = if (-not [string]::IsNullOrEmpty($delRes.StdErr)) { $delRes.StdErr } else { $delRes.StdOut }
            Exit-WithError "failed to delete Windows Service '$effServiceName' (exit $($delRes.ExitCode)): $detail"
        } else {
            Write-InstallLog "removed Windows Service '$effServiceName'"
        }
    } else {
        Invoke-StopOpsletServiceAndProcess -ServiceName $effServiceName -AgentExePath $agentPath -TouchService $false
    }

    if ($hasLegacyTask) {
        $null = Invoke-RemoveLegacyScheduledTask -TaskName $effServiceName -Reason 'uninstall'
        Invoke-StopAgentProcessByPath -CandidatePaths @($agentPath)
    }

    foreach ($bin in @($agentPath, $cliPath)) {
        if (Test-Path -LiteralPath $bin) {
            if (-not (Test-DirectoryWritable -DirPath (Split-Path -Path $bin -Parent))) {
                Confirm-Administrator -Reason "remove $bin"
            }
            Remove-Item -LiteralPath $bin -Force
            Write-InstallLog "removed $bin"
        }
    }

    if (Test-IsAdministrator) {
        Invoke-UpdateSystemPath -Dir $effBinDir -Action 'remove'
    }

    if (Test-Path -LiteralPath $effBinDir -PathType Container) {
        $remaining = Get-ChildItem -LiteralPath $effBinDir -Force -ErrorAction SilentlyContinue
        if ($null -eq $remaining -or @($remaining).Count -eq 0) {
            Remove-Item -LiteralPath $effBinDir -Force -ErrorAction SilentlyContinue
        }
    }

    if ($effPurge) {
        $cfgDir = Split-Path -Path $effConfig -Parent
        $cfgName = Split-Path -Path $effConfig -Leaf
        if (-not [string]::IsNullOrEmpty($cfgDir) -and (Test-Path -LiteralPath $cfgDir -PathType Container) -and
            -not (Test-DirectoryWritable -DirPath $cfgDir)) {
            Confirm-Administrator -Reason "purge $effConfig"
        }
        if (Test-Path -LiteralPath $effConfig) {
            Remove-Item -LiteralPath $effConfig -Force
            Write-InstallLog "removed config file $effConfig"
        }
        if (-not [string]::IsNullOrEmpty($cfgDir) -and (Test-Path -LiteralPath $cfgDir -PathType Container)) {
            $backups = Get-ChildItem -LiteralPath $cfgDir -Filter "${cfgName}.bak.*" -File -ErrorAction SilentlyContinue
            foreach ($bak in $backups) {
                Remove-Item -LiteralPath $bak.FullName -Force
                Write-InstallLog "removed config backup $($bak.FullName)"
            }
            $remCfg = Get-ChildItem -LiteralPath $cfgDir -Force -ErrorAction SilentlyContinue
            if ($null -eq $remCfg -or @($remCfg).Count -eq 0) {
                Remove-Item -LiteralPath $cfgDir -Force -ErrorAction SilentlyContinue
            }
        }
    } elseif (Test-Path -LiteralPath $effConfig) {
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
            Write-InstallLog "  service:      restart Windows Service '$effServiceName'"
        } else {
            Write-InstallLog '  service:      skip restart (-NoService)'
        }
        return
    }

    $cfgDir = Split-Path -Path $effConfig -Parent
    if (-not (Test-DirectoryWritable -DirPath $cfgDir)) {
        Confirm-Administrator -Reason "update configuration file '$effConfig'"
    }
    if ((Test-Path -LiteralPath $effConfig -PathType Leaf) -and -not (Test-FileReadWrite -Path $effConfig)) {
        Confirm-Administrator -Reason "update configuration file '$effConfig'"
    }
    if ($effService) {
        Confirm-Administrator -Reason "restart Windows Service '$effServiceName'"
    }

    if (-not (Test-Path -LiteralPath $effConfig -PathType Leaf)) {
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

    $svcAccountSid = Get-ServiceAccountSid -ServiceName $effServiceName
    $null = Invoke-BackupConfig -Path $effConfig
    Protect-ExistingConfigBackup -ConfigPath $effConfig
    Write-ConfigText -Path $effConfig -Lines $mergedArr -ServiceAccountSid $svcAccountSid
    Write-InstallLog "updated config file $effConfig"

    if ($effService) {
        Invoke-RestartAgentService -ServiceName $effServiceName -AgentExePath $agentPath -ConfigPath $effConfig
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
Test-VersionTag -Name '-Version' -Value $effVersion
Test-NoCrLf -Name '-BaseUrl' -Value $effBaseUrl
Test-HttpUrl -Name '-BaseUrl' -Value $effBaseUrl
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
        if ((Test-Path -LiteralPath $effConfig) -and -not $effForceConfig) {
            Write-InstallLog "  config:        preserve existing $effConfig"
        } else {
            if (Test-Path -LiteralPath $effConfig) {
                Write-InstallLog "  backup:        ${effConfig}.bak.<YYYYMMDDHHMMSS>"
            }
            Write-InstallLog "  config:        write $effConfig"
            if (-not [string]::IsNullOrEmpty($cfgValues['token'])) {
                Write-InstallLog '    token       = <provided>'
            } elseif ((Test-Path -LiteralPath $effConfig) -and $effForceConfig -and $cfgSources['token'] -eq 0) {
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
            Write-InstallLog "  service:       Windows Service '$effServiceName' (LocalSystem on create, Automatic, Tcpip dependency, auto-restart on failure)"
            Write-InstallLog "  legacy task:   remove root Scheduled Task '$effServiceName' if present (backward-compatibility migration)"
        } else {
            Write-InstallLog '  service:       disabled (-NoService)'
        }
    }
    return
}

# --- Privilege checks ---

if ($effService) {
    Confirm-Administrator -Reason "register and start Windows Service '$effServiceName'"
}
if ($effAddPath) {
    Confirm-Administrator -Reason 'modify the system PATH environment variable'
}
if (-not (Test-DirectoryWritable -DirPath $effBinDir)) {
    Confirm-Administrator -Reason "install binaries into '$effBinDir'"
}
if ($effInstallAgent -and (-not (Test-Path -LiteralPath $effConfig) -or $effForceConfig)) {
    if (-not (Test-DirectoryWritable -DirPath (Split-Path -Path $effConfig -Parent))) {
        Confirm-Administrator -Reason "write configuration to '$effConfig'"
    }
    if ((Test-Path -LiteralPath $effConfig -PathType Leaf) -and -not (Test-FileReadWrite -Path $effConfig)) {
        Confirm-Administrator -Reason "overwrite configuration file '$effConfig'"
    }
}

# --- Download, verify, extract, and install ---

$tmpDir = Join-Path -Path ([System.IO.Path]::GetTempPath()) -ChildPath ("opslet-install-" + [Guid]::NewGuid().ToString('N'))
$extractDir = Join-Path -Path $tmpDir -ChildPath 'extract'
[System.IO.Directory]::CreateDirectory($extractDir) | Out-Null

$generatedToken = ''
$configAction = ''

try {
    $archiveFile = $null
    if (-not [string]::IsNullOrEmpty($effArchive)) {
        $resolvedArchive = Resolve-NormalizedPath -PathValue $effArchive
        if (-not (Test-Path -LiteralPath $resolvedArchive -PathType Leaf)) {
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
            Test-VersionTag -Name 'resolved version' -Value $resolvedVersion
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
    Expand-Archive -LiteralPath $archiveFile -DestinationPath $extractDir -Force

    $agentSrc = $null
    if ($effInstallAgent) {
        $agentMember = "opslet-${targetPlatform}-tls-${effTls}.exe"
        $agentSrc = Find-ArchiveMember -RootDir $extractDir -FileName $agentMember
        if ($null -eq $agentSrc) {
            Exit-WithError "expected agent binary '$agentMember' not found in archive"
        }

        if ($effService -and -not (Test-AgentWinServiceSupport -ExePath $agentSrc)) {
            Exit-WithError "agent binary '$agentMember' does not support --win-service; upgrade to a newer opslet release or pass -NoService"
        }
    }

    $cliSrc = $null
    if ($effInstallCli) {
        $cliSrc = Find-ArchiveMember -RootDir $extractDir -FileName 'opsctl.exe'
        if ($null -eq $cliSrc) {
            Exit-WithError "expected CLI binary 'opsctl.exe' not found in archive"
        }
    }

    if (-not (Test-Path -LiteralPath $effBinDir)) {
        [System.IO.Directory]::CreateDirectory($effBinDir) | Out-Null
    }

    $agentRollbackPath = Join-Path -Path $tmpDir -ChildPath 'opslet.exe.rollback'
    $cliRollbackPath = Join-Path -Path $tmpDir -ChildPath 'opsctl.exe.rollback'
    $agentHadExisting = $false
    $agentModified = $false
    $cliHadExisting = $false
    $cliModified = $false
    $configHadExisting = $false
    $configModified = $false
    $configBackupPath = $null
    $serviceHadExisting = $false
    $servicePrevImagePath = ''
    $serviceScmModified = $false
    $serviceWasRunning = $false
    $serviceStopped = $false
    $svcAccountSid = $null

    if ($effInstallAgent) {
        $svcAccountSid = Get-ServiceAccountSid -ServiceName $effServiceName
        if (Test-Path -LiteralPath $agentPath -PathType Leaf) {
            [System.IO.File]::Copy($agentPath, $agentRollbackPath, $true)
            $agentHadExisting = $true
        }
        $configHadExisting = (Test-Path -LiteralPath $effConfig -PathType Leaf)
        if ($effService) {
            $preSvc = Get-OpsletService -Name $effServiceName
            if ($null -ne $preSvc) {
                $serviceHadExisting = $true
                $servicePrevImagePath = Get-ServiceImagePath -Name $effServiceName
                try {
                    $serviceWasRunning = (
                        $preSvc.Status -eq [System.ServiceProcess.ServiceControllerStatus]::Running -or
                        $preSvc.Status -eq [System.ServiceProcess.ServiceControllerStatus]::StartPending
                    )
                } finally {
                    $preSvc.Dispose()
                }
            }
        }
    }
    if ($effInstallCli -and (Test-Path -LiteralPath $cliPath -PathType Leaf)) {
        [System.IO.File]::Copy($cliPath, $cliRollbackPath, $true)
        $cliHadExisting = $true
    }

    try {
        if ($effInstallAgent) {
            if ($effService) {
                $null = Invoke-RemoveLegacyScheduledTask -TaskName $effServiceName -Reason 'migrated to Windows Service'
            }

            if ($effService -and $serviceHadExisting) {
                $serviceStopped = $true
            }
            Invoke-StopOpsletServiceAndProcess -ServiceName $effServiceName -AgentExePath $agentPath -TouchService $effService
            $agentModified = $true
            Invoke-CopyFileWithRetry -SourcePath $agentSrc -DestinationPath $agentPath
            Write-InstallLog "installed opslet ($effTls) to $agentPath"
        }

        if ($effInstallCli) {
            $cliModified = $true
            Invoke-CopyFileWithRetry -SourcePath $cliSrc -DestinationPath $cliPath
            Write-InstallLog "installed opsctl to $cliPath"
        }

        if ($effAddPath) {
            Invoke-UpdateSystemPath -Dir $effBinDir -Action 'add'
        }

        if ($effInstallAgent) {
            if ((Test-Path -LiteralPath $effConfig) -and -not $effForceConfig) {
                $configAction = 'preserved'
                if ((Test-IsAdministrator) -or (Test-FileReadWrite -Path $effConfig)) {
                    $cfgParent = Split-Path -Path $effConfig -Parent
                    if (-not [string]::IsNullOrEmpty($cfgParent) -and (Test-IsDefaultConfigDir -DirPath $cfgParent)) {
                        Protect-OpsletDirectoryAcl -Path $cfgParent -ServiceAccountSid $svcAccountSid
                    }
                    Protect-OpsletFileAcl -Path $effConfig -ServiceAccountSid $svcAccountSid
                    Protect-ExistingConfigBackup -ConfigPath $effConfig
                }
                Write-InstallLog "preserving existing config file $effConfig (pass -UpdateConfig or -ForceConfig to modify)"
            } else {
                if (Test-Path -LiteralPath $effConfig -PathType Leaf) {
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
                    $configBackupPath = Invoke-BackupConfig -Path $effConfig
                    Protect-ExistingConfigBackup -ConfigPath $effConfig
                }
                if ([string]::IsNullOrEmpty($cfgValues['token'])) {
                    $generatedToken = Get-RandomToken
                    $cfgValues['token'] = $generatedToken
                }
                $entries = [ordered]@{}
                foreach ($key in $cfgValues.Keys) {
                    $entries[$key] = $cfgValues[$key]
                }
                $configModified = $true
                Write-OpsletConfig -Path $effConfig -Entries $entries -ServiceAccountSid $svcAccountSid
                $configAction = 'written'
                Write-InstallLog "wrote config file $effConfig"
            }

            if ($effService) {
                $serviceScmModified = $true
                Invoke-RegisterAgentService -ServiceName $effServiceName -AgentExePath $agentPath -ConfigPath $effConfig -RequireRunning $serviceWasRunning
            }
        }
    } catch {
        $installErr = $_
        Write-InstallWarnLog "installation failed ($($installErr.Exception.Message)); rolling back changes"

        if ($effService -and $serviceScmModified) {
            try {
                Invoke-StopOpsletServiceAndProcess -ServiceName $effServiceName -AgentExePath $agentPath -TouchService $true
            } catch {
                Write-InstallWarnLog "failed to stop Windows Service '${effServiceName}' before rollback: $($_.Exception.Message)"
            }
        }

        if ($agentModified) {
            try {
                if ($agentHadExisting -and (Test-Path -LiteralPath $agentRollbackPath -PathType Leaf)) {
                    Invoke-CopyFileWithRetry -SourcePath $agentRollbackPath -DestinationPath $agentPath
                    Write-InstallWarnLog "restored previous agent binary to $agentPath"
                } elseif (-not $agentHadExisting -and (Test-Path -LiteralPath $agentPath -PathType Leaf)) {
                    Remove-Item -LiteralPath $agentPath -Force -ErrorAction SilentlyContinue
                    Write-InstallWarnLog "removed partially installed agent binary $agentPath"
                }
            } catch {
                Write-InstallWarnLog "failed to roll back ${agentPath}: $($_.Exception.Message)"
            }
        }

        if ($cliModified) {
            try {
                if ($cliHadExisting -and (Test-Path -LiteralPath $cliRollbackPath -PathType Leaf)) {
                    Invoke-CopyFileWithRetry -SourcePath $cliRollbackPath -DestinationPath $cliPath
                    Write-InstallWarnLog "restored previous CLI binary to $cliPath"
                } elseif (-not $cliHadExisting -and (Test-Path -LiteralPath $cliPath -PathType Leaf)) {
                    Remove-Item -LiteralPath $cliPath -Force -ErrorAction SilentlyContinue
                    Write-InstallWarnLog "removed partially installed CLI binary $cliPath"
                }
            } catch {
                Write-InstallWarnLog "failed to roll back ${cliPath}: $($_.Exception.Message)"
            }
        }

        if ($configModified) {
            try {
                if ($configHadExisting -and -not [string]::IsNullOrEmpty($configBackupPath) -and (Test-Path -LiteralPath $configBackupPath -PathType Leaf)) {
                    Invoke-CopyFileWithRetry -SourcePath $configBackupPath -DestinationPath $effConfig
                    Protect-OpsletFileAcl -Path $effConfig -ServiceAccountSid $svcAccountSid
                    Write-InstallWarnLog "restored previous config to $effConfig from $configBackupPath"
                } elseif (-not $configHadExisting -and (Test-Path -LiteralPath $effConfig -PathType Leaf)) {
                    Remove-Item -LiteralPath $effConfig -Force -ErrorAction SilentlyContinue
                    Write-InstallWarnLog "removed newly created config $effConfig"
                }
            } catch {
                Write-InstallWarnLog "failed to roll back config ${effConfig}: $($_.Exception.Message)"
            }
        }

        if ($effService -and $serviceScmModified) {
            try {
                if (-not $serviceHadExisting) {
                    $rbSvc = Get-OpsletService -Name $effServiceName
                    if ($null -ne $rbSvc) {
                        $rbSvc.Dispose()
                        $delRes = Invoke-ScCommand -Arguments "delete $effServiceName"
                        if ($delRes.ExitCode -eq 0) {
                            Write-InstallWarnLog "removed partially registered Windows Service '$effServiceName'"
                        } else {
                            Write-InstallWarnLog "failed to remove partially registered Windows Service '$effServiceName' (exit $($delRes.ExitCode))"
                        }
                    }
                } elseif (-not [string]::IsNullOrEmpty($servicePrevImagePath)) {
                    $prevEscapedBinPath = ConvertTo-Win32ArgString -Value $servicePrevImagePath
                    $cfgRes = Invoke-ScCommand -Arguments "config $effServiceName binPath= $prevEscapedBinPath"
                    if ($cfgRes.ExitCode -eq 0) {
                        Write-InstallWarnLog "restored previous binPath for Windows Service '$effServiceName'"
                    } else {
                        Write-InstallWarnLog "failed to restore previous binPath for Windows Service '$effServiceName' (exit $($cfgRes.ExitCode))"
                    }
                }
            } catch {
                Write-InstallWarnLog "failed to roll back Windows Service '${effServiceName}': $($_.Exception.Message)"
            }
        }

        if ($serviceStopped -and $serviceWasRunning) {
            try {
                Write-InstallWarnLog "attempting to restart Windows Service '$effServiceName' after rollback"
                $rollbackExePath = Get-ServiceExecutablePath -Name $effServiceName -FallbackPath $agentPath
                $null = Invoke-StartOpsletService -ServiceName $effServiceName -AgentExePath $rollbackExePath -ConfigPath $effConfig
            } catch {
                Write-InstallWarnLog "failed to restart Windows Service '${effServiceName}' after rollback: $($_.Exception.Message)"
            }
        }

        throw $installErr
    }
} finally {
    if (Test-Path -LiteralPath $tmpDir) {
        Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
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
        Write-InstallLog "service cmds:  Get-Service -Name '$effServiceName'; Start-Service -Name '$effServiceName'; Stop-Service -Name '$effServiceName'; Restart-Service -Name '$effServiceName'"
        Write-InstallLog "event logs:    Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'opslet' } -MaxEvents 20"
    }
    if (-not [string]::IsNullOrEmpty($generatedToken)) {
        [Console]::Out.WriteLine('')
        Write-InstallLog "generated random token (saved to ${effConfig}, shown once):"
        [Console]::Out.WriteLine("  $generatedToken")
    }
}
