<#
.SYNOPSIS
    Provision and harden a fresh Debian/Ubuntu server: create an admin user, install
    SSH keys, copy install-docker.sh, harden sshd (custom port, key-only login, no
    root), enable ufw + unattended-upgrades + sysctl hardening, optionally install
    Docker, and add a validated local ~/.ssh/config entry.

.DESCRIPTION
    Run as: pwsh -File .\new-server-ssh-config.ps1   (PowerShell 7+)

    Every *.pub file next to this script is installed on the server, so each
    machine that should reach the server keeps its public key in this folder.

    Lockout safety is the design constraint:
      * nothing touches the server until every local input validates and the plan
        is confirmed;
      * key-based login is proven to work BEFORE root login and password auth are
        turned off;
      * the firewall opens the new SSH port BEFORE sshd moves to it;
      * /etc/ssh is tarballed before it is edited, and if key login on the new port
        fails the script AUTOMATICALLY RESTORES it over the still-open root session.

    Every remote command, its exit status and its output are appended to a
    transcript log (see -LogPath). Secrets are redacted from that log.

.PARAMETER Server
    Server IP or hostname. Prompted (and validated) when omitted.

.PARAMETER ServerAlias
    Host alias to write into ~/.ssh/config. Prompted when omitted.

.PARAMETER NewUser
    Admin account to create. Defaults to 'alireza'.

.PARAMETER InitialPort
    Port sshd is listening on right now. Defaults to 22.

.PARAMETER SshPort
    Port to move sshd to. Prompted when omitted; pass the same value as
    -InitialPort to leave the port alone.

.PARAMETER ExtraAllowPorts
    Additional TCP ports to open in ufw, e.g. -ExtraAllowPorts 80,443
    Accepts a list or a single delimited string, because pwsh -File
    collapses "80,443" into one argument (and int-casts it to 80443).

.PARAMETER KeepRootLogin
    Leave PermitRootLogin alone.

.PARAMETER KeepPasswordAuth
    Leave PasswordAuthentication enabled (it is otherwise disabled once key login
    is verified).

.PARAMETER SkipAllowUsers
    Do not restrict SSH logins to -NewUser.

.PARAMETER SkipFirewall / SkipAutoUpdates / SkipSysctl
    Opt out of individual hardening stages.

.PARAMETER RateLimitSsh
    Opt IN to ufw rate limiting on the SSH port ('ufw limit': a source is dropped
    after 6 connections in 30s). Off by default, and never applied to
    -ExtraAllowPorts, where it would throttle ordinary traffic.

.PARAMETER InstallFail2ban
    Opt IN to installing fail2ban with an sshd jail. Off by default and not
    recommended: with key-only login it adds little, and its bans have locked our
    own automation out of servers before. Use it only when you have a reason.

.PARAMETER InstallDocker
    Run install-docker.sh on the server as the last provisioning step.

.PARAMETER DockerMirror
    Docker Hub pull-through mirror written into /etc/docker/daemon.json when
    -InstallDocker is used. Defaults to https://mirror.cloud.ir (works from
    Iranian datacenters, Docker Hub itself is rate-limited/blocked from Iran).
    Pass 'none' to configure no mirror.

.PARAMETER DryRun
    Validate everything locally, print the plan, and exit without connecting.

.PARAMETER Yes
    Skip the confirmation prompt.

.PARAMETER LogPath
    Transcript log file. Defaults to %TEMP%\new-server-provision-<timestamp>.log

.NOTES
    Requires the Posh-SSH module. Uses the Windows OpenSSH client (ssh, ssh-keygen)
    for extra validation when available.
#>
#Requires -Version 7.0

[CmdletBinding()]
param(
    [string]$Server,
    [string]$ServerAlias,
    [string]$NewUser = 'alireza',
    [int]$InitialPort = 22,
    [int]$SshPort = 0,
    [string[]]$ExtraAllowPorts = @(),
    [switch]$KeepRootLogin,
    [switch]$KeepPasswordAuth,
    [switch]$SkipAllowUsers,
    [switch]$SkipFirewall,
    [switch]$RateLimitSsh,
    [switch]$InstallFail2ban,
    [switch]$SkipAutoUpdates,
    [switch]$SkipSysctl,
    [switch]$InstallDocker,
    [string]$DockerMirror = 'https://mirror.cloud.ir',
    [switch]$DryRun,
    [switch]$Yes,
    [string]$LogPath
)

$ErrorActionPreference = 'Stop'
$SessionId = $null

# pwsh -File hands "80,443" over as ONE string, and [int[]] then reads it
# as 80443 via the thousands separator. Split whatever shape arrived.
$ExtraPorts = @()
foreach ($chunk in $ExtraAllowPorts) {
    foreach ($tok in ("$chunk" -split '[,;\s]+')) { if ($tok) { $ExtraPorts += $tok } }
}

$Script:StartTime  = Get-Date
$Script:StepNo     = 0
$Script:TotalSteps = 13
$Script:WarnCount  = 0
$Script:LogPath    = $null

# ===========================================================================
# TUI + logging
# ===========================================================================

function Get-RuleWidth {
    $w = 78
    try {
        $cw = $Host.UI.RawUI.WindowSize.Width
        if ($cw -gt 0) { $w = [Math]::Min([Math]::Max($cw - 1, 60), 100) }
    } catch { }
    return $w
}

function Write-LogLine {
    param([string]$Text)
    if (-not $Script:LogPath) { return }
    $stamp = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
    try { Add-Content -LiteralPath $Script:LogPath -Value "[$stamp] $Text" -Encoding UTF8 } catch { }
}

function Write-Rule {
    param([string]$Color = 'DarkGray', [char]$Char = '-')
    Write-Host ([string]$Char * (Get-RuleWidth)) -ForegroundColor $Color
}

function Write-Section {
    param([string]$Title)
    Write-Host ''
    Write-Rule 'DarkCyan'
    Write-Host "  $Title" -ForegroundColor Cyan
    Write-Rule 'DarkCyan'
    Write-LogLine "--- $Title ---"
}

function Write-Banner {
    param([string]$Title, [string]$Subtitle)
    Write-Host ''
    Write-Rule 'DarkCyan' '='
    Write-Host "  $Title" -ForegroundColor Cyan
    if ($Subtitle) { Write-Host "  $Subtitle" -ForegroundColor DarkGray }
    Write-Rule 'DarkCyan' '='
    Write-LogLine "=== $Title === $Subtitle"
}

function Write-Step {
    param([string]$Text)
    $Script:StepNo++
    $label = '[{0,2}/{1}]' -f $Script:StepNo, $Script:TotalSteps
    Write-Host ''
    Write-Host "$label " -ForegroundColor DarkCyan -NoNewline
    Write-Host $Text -ForegroundColor White
    Write-LogLine "STEP $label $Text"
}

function Write-Detail {
    param([string]$Text)
    Write-Host "         $Text" -ForegroundColor DarkGray
    Write-LogLine "  . $Text"
}

function Write-Ok {
    param([string]$Text)
    Write-Host '   [ok] ' -ForegroundColor Green -NoNewline
    Write-Host $Text -ForegroundColor Gray
    Write-LogLine "  OK   $Text"
}

function Write-Warn {
    param([string]$Text)
    $Script:WarnCount++
    Write-Host '   [!!] ' -ForegroundColor Yellow -NoNewline
    Write-Host $Text -ForegroundColor Yellow
    Write-LogLine "  WARN $Text"
}

function Write-Err {
    param([string]$Text)
    Write-Host '   [xx] ' -ForegroundColor Red -NoNewline
    Write-Host $Text -ForegroundColor Red
    Write-LogLine "  ERR  $Text"
}

function Write-Skip {
    param([string]$Text)
    Write-Host '   [--] ' -ForegroundColor DarkYellow -NoNewline
    Write-Host $Text -ForegroundColor DarkYellow
    Write-LogLine "  SKIP $Text"
}

function Write-Field {
    param([string]$Name, [string]$Value, [string]$Color = 'White')
    Write-Host ('   {0,-16}: ' -f $Name) -ForegroundColor DarkGray -NoNewline
    Write-Host $Value -ForegroundColor $Color
    Write-LogLine ('  {0,-16}: {1}' -f $Name, $Value)
}

# ===========================================================================
# Validators
#   Each returns an array of problem strings; empty == valid.
# ===========================================================================

function Get-Problems {
    <# A validator that finds nothing returns an empty array, which arrives in a
       variable as $null - and @($null).Count is 1, not 0. Normalise here so no
       caller can mistake "valid" for "one unnamed problem". #>
    param($Result)
    return @(@($Result) | Where-Object { $null -ne $_ -and "$_".Trim() })
}

function Test-ServerAddress {
    param([string]$Value)
    $issues = @()
    $v = "$Value".Trim()
    if (-not $v) { return @('value is empty') }
    if ($v -match '\s') { $issues += 'contains whitespace' }

    $ip = [ipaddress]::Any
    if ([ipaddress]::TryParse($v, [ref]$ip)) {
        if ($ip.AddressFamily -eq 'InterNetwork') {
            if ($v -notmatch '^\d{1,3}(\.\d{1,3}){3}$') { $issues += 'not a full dotted-quad IPv4 address' }
            elseif ($v -eq '0.0.0.0' -or $v -like '127.*') { $issues += "'$v' is not a remote address" }
        }
        return $issues
    }

    # RFC 1123 hostname: labels of alphanumerics and hyphens, no leading/trailing hyphen.
    if ($v.Length -gt 253) { $issues += 'hostname longer than 253 characters' }
    foreach ($label in ($v -split '\.')) {
        if ($label.Length -lt 1 -or $label.Length -gt 63) { $issues += "invalid label length in '$label'"; continue }
        if ($label -notmatch '^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?$') { $issues += "invalid hostname label '$label'" }
    }
    if ($v -eq 'localhost') { $issues += "'localhost' is not a remote server" }
    return $issues
}

function Test-SshAlias {
    param([string]$Value)
    $issues = @()
    $v = "$Value".Trim()
    if (-not $v) { return @('value is empty') }
    if ($v -match '\s') { $issues += 'contains whitespace (ssh_config would read it as multiple host patterns)' }
    # '*', '?' and '!' are ssh_config pattern operators - an alias containing them
    # would silently apply its settings to other hosts.
    if ($v -match '[*?!]') { $issues += 'contains an ssh_config pattern character (* ? !)' }
    if ($v -match '[#"''\\/:@]') { $issues += 'contains a character that is not valid in a Host alias' }
    if ($v -notmatch '^[A-Za-z0-9]') { $issues += 'must start with a letter or digit' }
    if ($v -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]*$') { $issues += 'only letters, digits, dot, dash and underscore are allowed' }
    if ($v.Length -gt 64) { $issues += 'longer than 64 characters' }
    return $issues
}

function Test-LinuxUserName {
    param([string]$Value)
    $issues = @()
    $v = "$Value".Trim()
    if (-not $v) { return @('value is empty') }
    # useradd's own NAME_REGEX on Debian/Ubuntu. -cnotmatch because PowerShell's
    # -notmatch is case-insensitive and would let 'Alireza' through.
    if ($v -cnotmatch '^[a-z_][a-z0-9_-]*\$?$') { $issues += 'must match ^[a-z_][a-z0-9_-]*$ (lowercase only, no spaces)' }
    if ($v.Length -gt 32) { $issues += 'longer than 32 characters' }
    if ($v -eq 'root') { $issues += "'root' already exists; pick a different name" }
    return $issues
}

function Test-TcpPort {
    param([string]$Value)
    $issues = @()
    $v = "$Value".Trim()
    if (-not $v) { return @('value is empty') }
    $n = 0
    if (-not [int]::TryParse($v, [ref]$n)) { return @('not a number') }
    if ($n -lt 1 -or $n -gt 65535) { return @('must be between 1 and 65535') }
    # Ports these services normally own - moving sshd onto one is a foot-gun.
    $taken = @{ 25 = 'smtp'; 53 = 'dns'; 80 = 'http'; 110 = 'pop3'; 143 = 'imap'; 443 = 'https';
                3306 = 'mysql'; 5432 = 'postgres'; 6379 = 'redis'; 8080 = 'http-alt'; 27017 = 'mongodb' }
    if ($taken.ContainsKey($n)) { $issues += "port $n is normally used by $($taken[$n])" }
    if ($n -ne 22 -and $n -lt 1024) { $issues += "port $n is a privileged well-known port; prefer something above 1024" }
    return $issues
}

function Test-PublicKeyFile {
    <# Rejects junk, mislabelled files, and - importantly - a PRIVATE key that got
       dropped in the folder with a .pub extension. #>
    param([string]$Path)
    $issues = @()
    $keyCount = 0
    $raw = Get-Content -Raw -LiteralPath $Path -ErrorAction SilentlyContinue
    if ($null -eq $raw) { $raw = '' }
    if ($raw -match 'PRIVATE KEY') { return @('file contains a PRIVATE key - refusing to upload it') }

    $validTypes = '^(ssh-rsa|ssh-dss|ssh-ed25519|ecdsa-sha2-nistp(256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)$'
    foreach ($line in ($raw -split "`r?`n")) {
        $t = $line.Trim()
        if (-not $t -or $t.StartsWith('#')) { continue }
        $keyCount++
        $parts = $t -split '\s+'
        if ($parts.Count -lt 2) { $issues += "line $keyCount is malformed (expected '<type> <base64> [comment]')"; continue }
        # -cnotmatch: SSH key types are case-sensitive, 'SSH-RSA' is not valid.
        if ($parts[0] -cnotmatch $validTypes) { $issues += "line $keyCount has unknown key type '$($parts[0])'" }
        try { [void][Convert]::FromBase64String($parts[1]) }
        catch { $issues += "line $keyCount key body is not valid base64" }
    }
    if ($keyCount -eq 0) { $issues += 'contains no key lines' }
    return $issues
}

function Get-PublicKeyBody {
    <# '<type> <base64>' with any comment stripped - the part that identifies a key. #>
    param([string]$PubPath)
    $line = Get-Content -LiteralPath $PubPath -TotalCount 1 -ErrorAction SilentlyContinue
    if (-not $line) { return $null }
    $p = "$line".Trim() -split '\s+'
    if ($p.Count -lt 2) { return $null }
    return "$($p[0]) $($p[1])"
}

function Find-MatchingPrivateKey {
    <# Finds the private half of a public key we are about to deploy, matching on key
       CONTENT rather than filename. The public key is commonly stored under a
       descriptive name (personal-laptop-windows-key.pub) while its private half sits
       at ~/.ssh/id_rsa; a filename-only lookup finds nothing, which then silently
       blocks login verification and leaves IdentityFile unset. #>
    param(
        [Parameter(Mandatory)][System.IO.FileInfo[]]$PublicKeys,
        [string]$SshKeygenPath
    )

    # Fast path: private key sitting next to the public one under the same name.
    foreach ($k in $PublicKeys) {
        foreach ($cand in @((Join-Path $HOME ".ssh\$($k.BaseName)"), (Join-Path $k.DirectoryName $k.BaseName))) {
            if (Test-Path -LiteralPath $cand -PathType Leaf) {
                return [pscustomobject]@{ PrivateKey = $cand; PublicKey = $k; MatchedBy = 'filename' }
            }
        }
    }

    $wanted = @{}
    foreach ($k in $PublicKeys) {
        $body = Get-PublicKeyBody $k.FullName
        if ($body) { $wanted[$body] = $k }
    }
    if ($wanted.Count -eq 0) { return $null }

    # Files in ~/.ssh that are never private keys - skip so ssh-keygen is not run
    # against a 10 KB known_hosts on every pass.
    $skip = @('config', 'known_hosts', 'known_hosts.old', 'authorized_keys', 'environment', 'rc', 'agent.env')
    $dirs = @((Join-Path $HOME '.ssh'), $PSScriptRoot) | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -Unique

    foreach ($dir in $dirs) {
        foreach ($f in @(Get-ChildItem -LiteralPath $dir -File -ErrorAction SilentlyContinue)) {
            if ($f.Extension -eq '.pub') { continue }
            if ($skip -contains $f.Name.ToLower()) { continue }

            $body = $null
            # A sibling .pub is authoritative and costs nothing - and it still works
            # when the private key is passphrase-protected.
            $sibling = "$($f.FullName).pub"
            if (Test-Path -LiteralPath $sibling -PathType Leaf) {
                $body = Get-PublicKeyBody $sibling
            } elseif ($SshKeygenPath) {
                $derived = & $SshKeygenPath -y -P '' -f $f.FullName 2>$null
                if ($LASTEXITCODE -eq 0 -and $derived) {
                    $p = ("$derived".Trim() -split '\s+')
                    if ($p.Count -ge 2) { $body = "$($p[0]) $($p[1])" }
                }
            }

            if ($body -and $wanted.ContainsKey($body)) {
                return [pscustomobject]@{ PrivateKey = $f.FullName; PublicKey = $wanted[$body]; MatchedBy = 'key body' }
            }
        }
    }
    return $null
}

function Read-Validated {
    <# Prompt until the value passes $Validator, instead of accepting garbage and
       failing halfway through provisioning. #>
    param(
        [Parameter(Mandatory)][string]$Prompt,
        [Parameter(Mandatory)][scriptblock]$Validator,
        [string]$Default,
        [int]$MaxAttempts = 5
    )
    for ($i = 1; $i -le $MaxAttempts; $i++) {
        $shown = if ($Default) { "$Prompt [$Default]" } else { $Prompt }
        $value = Read-Host $shown
        if (-not $value -and $Default) { $value = $Default }
        $value = "$value".Trim()
        $problems = Get-Problems (& $Validator $value)
        if ($problems.Count -eq 0) { return $value }
        foreach ($p in $problems) { Write-Err $p }
    }
    throw "No valid value provided after $MaxAttempts attempts."
}

function Resolve-Input {
    <# Use the parameter when supplied (validating it just as hard), otherwise prompt. #>
    param(
        [string]$Provided,
        [Parameter(Mandatory)][string]$Prompt,
        [Parameter(Mandatory)][scriptblock]$Validator,
        [string]$Default
    )
    if ($Provided) {
        $problems = Get-Problems (& $Validator $Provided)
        if ($problems.Count -gt 0) {
            foreach ($p in $problems) { Write-Err "$($Prompt.Trim()): $p" }
            throw "Invalid value '$Provided'."
        }
        return $Provided.Trim()
    }
    return Read-Validated -Prompt $Prompt -Validator $Validator -Default $Default
}

function Read-PasswordTwice {
    param([Parameter(Mandatory)][string]$Prompt, [int]$MinLength = 8)
    for ($i = 1; $i -le 5; $i++) {
        $a = Read-Host $Prompt -AsSecureString
        $pa = [System.Net.NetworkCredential]::new('', $a).Password
        if ([string]::IsNullOrWhiteSpace($pa)) { Write-Err 'password cannot be empty'; continue }
        if ($pa.Length -lt $MinLength) { Write-Err "password must be at least $MinLength characters"; continue }
        $b = Read-Host '   confirm password' -AsSecureString
        $pb = [System.Net.NetworkCredential]::new('', $b).Password
        if ($pa -ne $pb) { Write-Err 'passwords do not match'; continue }
        return $pa
    }
    throw 'Could not read a valid password.'
}

# ===========================================================================
# Remote helpers
# ===========================================================================

function Invoke-Remote {
    <# Runs a command over the root SSH session and throws on a non-zero exit
       status. The original script discarded every exit code, so failures went
       unnoticed and the run continued to the root-login-disable step regardless.

       -Label   short description used in the log instead of the raw command
                (keeps base64 blobs out of the transcript).
       -Secret  never write the command to the log at all. #>
    param(
        [Parameter(Mandatory)][string]$Command,
        [string]$Label,
        [switch]$Secret,
        [switch]$AllowFail,
        [int]$TimeoutSec = 300
    )

    if ($Secret)      { $shown = '<redacted>' }
    elseif ($Label)   { $shown = $Label }
    else              { $shown = ($Command -split "`n" | Where-Object { $_.Trim() } | Select-Object -First 1) }
    Write-LogLine "  ssh> $shown"

    $result = Invoke-SSHCommand -SessionId $script:SessionId -Command $Command -TimeOut $TimeoutSec

    $out     = (@($result.Output) | Where-Object { $null -ne $_ -and "$_".Trim() }) -join "`n"
    $errText = (@($result.Error)  | Where-Object { $null -ne $_ -and "$_".Trim() }) -join "`n"
    Write-LogLine "  ssh< exit=$($result.ExitStatus)"
    if ($out)     { Write-LogLine "  stdout: $out" }
    if ($errText) { Write-LogLine "  stderr: $errText" }

    if ($result.ExitStatus -ne 0 -and -not $AllowFail) {
        Write-Err "remote command failed (exit $($result.ExitStatus)): $shown"
        foreach ($line in (($errText + "`n" + $out) -split "`n")) {
            if ($line.Trim()) { Write-Host "         $line" -ForegroundColor DarkRed }
        }
        throw "Remote command failed (exit $($result.ExitStatus)): $shown"
    }
    return $result
}

function Get-RemoteText {
    param($Result)
    return ((@($Result.Output) -join "`n").Trim())
}

function Show-RemoteOutput {
    param($Result)
    foreach ($line in @($Result.Output)) {
        if ($null -ne $line -and "$line".Trim()) { Write-Detail "$line".Trim() }
    }
}

function Send-RemoteContent {
    <# Writes a string to a remote file via base64 - no quoting hazards, no SCP
       round-trip, and no stray CR from a Windows-side string. #>
    param(
        [Parameter(Mandatory)][string]$Content,
        [Parameter(Mandatory)][string]$RemotePath,
        [string]$Mode  = '644',
        [string]$Owner = 'root:root',
        [string]$Label
    )
    $lf = ($Content -replace "`r`n", "`n")
    if (-not $lf.EndsWith("`n")) { $lf += "`n" }
    $b64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($lf))
    $tpl = @'
set -e
printf %s '{0}' | base64 -d > '{1}'
chmod {2} '{1}'
chown {3} '{1}'
'@
    $lbl = if ($Label) { $Label } else { "write $RemotePath" }
    Invoke-Remote -Command ($tpl -f $b64, $RemotePath, $Mode, $Owner) -Label $lbl | Out-Null
}

function Send-RemoteFile {
    <# Ships a local file over the existing SSH session as base64, stripping CR on
       arrival so Windows-edited shell scripts stay runnable. Returns remote sha256. #>
    param(
        [Parameter(Mandatory)][string]$LocalPath,
        [Parameter(Mandatory)][string]$RemotePath,
        [Parameter(Mandatory)][string]$Mode,
        [Parameter(Mandatory)][string]$Owner
    )
    $bytes = [IO.File]::ReadAllBytes($LocalPath)
    $b64 = [Convert]::ToBase64String($bytes)
    $tpl = @'
set -e
printf %s '{0}' | base64 -d > '{1}'
sed -i 's/\r$//' '{1}'
chmod {2} '{1}'
chown {3} '{1}'
sha256sum '{1}' | cut -d" " -f1
'@
    $r = Invoke-Remote -Command ($tpl -f $b64, $RemotePath, $Mode, $Owner) `
                       -Label "upload $(Split-Path -Leaf $LocalPath) -> $RemotePath ($($bytes.Length) bytes)"
    return (Get-RemoteText $r)
}

function Measure-TcpConnect {
    <# Returns connect time in ms, or -1 on failure.

       Test-NetConnection was doing a DNS lookup, an ICMP ping, a route lookup and
       only then a TCP probe - many seconds against an unreachable host. A raw async
       TcpClient connect answers the only question that matters, with a real timeout. #>
    param(
        [Parameter(Mandatory)][string]$ComputerName,
        [Parameter(Mandatory)][int]$Port,
        [int]$TimeoutMs = 4000,
        [int]$DnsTimeoutMs = 2000
    )
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $client = $null
    try {
        # Resolve on its own budget: a mistyped hostname should fail in DNS time,
        # not burn the whole connect timeout waiting on a handle that never signals.
        $addr = $null
        if (-not [Net.IPAddress]::TryParse($ComputerName, [ref]$addr)) {
            $dns = [Net.Dns]::GetHostAddressesAsync($ComputerName)
            if (-not $dns.Wait($DnsTimeoutMs)) { return -1 }
            $addrs = @($dns.Result)
            if ($addrs.Count -eq 0) { return -1 }
            $addr = $addrs[0]
        }

        $client = [Net.Sockets.TcpClient]::new($addr.AddressFamily)
        $iar = $client.BeginConnect($addr, $Port, $null, $null)
        if (-not $iar.AsyncWaitHandle.WaitOne($TimeoutMs, $false)) { return -1 }
        $client.EndConnect($iar)
        return [int]$sw.ElapsedMilliseconds
    } catch {
        return -1
    } finally {
        if ($client) { $client.Dispose() }
        $sw.Stop()
    }
}

function Connect-AsRoot {
    <# Prompts for the root password and PROVES it by logging in, re-prompting on an
       empty or rejected password. The previous version threw on an empty read and
       otherwise deferred the real login until much later in the run. #>
    param(
        [Parameter(Mandatory)][string]$ComputerName,
        [Parameter(Mandatory)][int]$Port,
        [int]$MaxAttempts = 3
    )
    for ($i = 1; $i -le $MaxAttempts; $i++) {
        $sec = Read-Host '   root password' -AsSecureString
        # SecureString.Length avoids decrypting the password just to length-check it.
        if ($null -eq $sec -or $sec.Length -eq 0) {
            Write-Err "password was empty (attempt $i/$MaxAttempts)"
            continue
        }
        $cred = New-Object System.Management.Automation.PSCredential('root', $sec)
        Write-Host '   checking root login ...' -ForegroundColor DarkGray
        try {
            # -AcceptKey blindly trusts the host key on first connect. Fine on a
            # trusted provisioning network; be aware it is a MITM window otherwise.
            $s = New-SSHSession -ComputerName $ComputerName -Port $Port -Credential $cred `
                                -AcceptKey -Force -ConnectionTimeout 20 -ErrorAction Stop
            if ($null -ne $s) {
                Write-Ok "root login accepted on ${ComputerName}:${Port} (session $($s.SessionId))"
                return [pscustomobject]@{ SessionId = $s.SessionId; Credential = $cred }
            }
            Write-Err "connection returned no session (attempt $i/$MaxAttempts)"
        } catch {
            Write-Err "root login failed (attempt $i/$MaxAttempts): $($_.Exception.Message)"
        }
    }
    throw "Could not authenticate as root on ${ComputerName}:${Port} after $MaxAttempts attempts."
}

function Test-KeyLogin {
    <# Opens a second session as the new user with the private key only. This is
       the gate that stands between us and a locked-out server. #>
    param(
        [Parameter(Mandatory)][string]$ServerName,
        [Parameter(Mandatory)][string]$UserName,
        [Parameter(Mandatory)][string]$KeyFile,
        [Parameter(Mandatory)][int]$Port
    )
    try {
        $emptyPass = New-Object System.Security.SecureString
        $emptyPass.MakeReadOnly()
        $cred = New-Object System.Management.Automation.PSCredential($UserName, $emptyPass)
        $s = New-SSHSession -ComputerName $ServerName -Port $Port -Credential $cred -KeyFile $KeyFile -AcceptKey -Force -ConnectionTimeout 20
        $who = Invoke-SSHCommand -SessionId $s.SessionId -Command 'id -un' -TimeOut 30
        $whoText = (@($who.Output) -join '').Trim()
        Remove-SSHSession -SessionId $s.SessionId | Out-Null
        Write-LogLine "  key-login check on port ${Port}: exit=$($who.ExitStatus) id=$whoText"
        return ($who.ExitStatus -eq 0 -and $whoText -eq $UserName)
    } catch {
        Write-LogLine "  key-login check on port ${Port} threw: $($_.Exception.Message)"
        return $false
    }
}

# ===========================================================================
# Log file + banner
# ===========================================================================

$stamp = (Get-Date).ToString('yyyyMMdd-HHmmss')
if (-not $LogPath) { $LogPath = Join-Path $env:TEMP "new-server-provision-$stamp.log" }
$Script:LogPath = $LogPath
try {
    New-Item -ItemType File -Path $Script:LogPath -Force | Out-Null
} catch {
    Write-Warning "Cannot write log to $Script:LogPath - continuing without a transcript."
    $Script:LogPath = $null
}

Write-Banner -Title 'NEW SERVER PROVISIONING + HARDENING' `
             -Subtitle 'admin user . ssh keys . sshd . ufw . auto-updates . sysctl . docker'
if ($Script:LogPath) { Write-Field 'Log' $Script:LogPath 'DarkGray' }

# ===========================================================================
# Pre-flight: validate everything local BEFORE touching the server
# ===========================================================================

Write-Section 'PRE-FLIGHT CHECKS'

# $PSScriptRoot, not '.' - the original used the current working directory, so
# running the script from anywhere else silently installed zero keys and then
# went on to disable root login.
if (-not $PSScriptRoot) { throw 'Run this as a script file, not pasted into a console.' }
Write-Ok "script directory: $PSScriptRoot"

$userIssues = Get-Problems (Test-LinuxUserName $NewUser)
if ($userIssues.Count -gt 0) {
    foreach ($i in $userIssues) { Write-Err "-NewUser '$NewUser': $i" }
    throw 'Invalid -NewUser value.'
}
Write-Ok "username '$NewUser' is a valid Linux account name"

foreach ($p in $ExtraPorts) {
    $pi = Get-Problems (Test-TcpPort $p)
    # Well-known ports are exactly what you would open here, so only hard-fail on
    # values that are not ports at all.
    $fatal = @($pi | Where-Object { $_ -match 'not a number|between 1 and 65535' })
    if ($fatal.Count -gt 0) { foreach ($i in $fatal) { Write-Err "-ExtraAllowPorts $p : $i" }; throw 'Invalid -ExtraAllowPorts value.' }
}
if ($ExtraPorts.Count -gt 0) { Write-Ok "extra ufw ports: $($ExtraPorts -join ', ')" }

# --- public keys -----------------------------------------------------------
$AllKeyFiles = @(Get-ChildItem -LiteralPath $PSScriptRoot -Filter '*.pub' -File)
if ($AllKeyFiles.Count -eq 0) {
    Write-Err "no *.pub files found in $PSScriptRoot"
    throw 'No public keys to install. Aborting before any server change is made.'
}

$KeyFiles = @()
foreach ($k in $AllKeyFiles) {
    $issues = Get-Problems (Test-PublicKeyFile $k.FullName)
    if ($issues.Count -gt 0) {
        Write-Warn "$($k.Name): skipped"
        foreach ($i in $issues) { Write-Detail $i }
    } else {
        $KeyFiles += $k
        Write-Ok "$($k.Name): valid"
    }
}
if ($KeyFiles.Count -eq 0) {
    throw 'Every *.pub file failed validation. Aborting before any server change is made.'
}

# --- OpenSSH client tooling (optional, used for extra validation) ----------
$SshExe    = Get-Command ssh        -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
$SshKeygen = Get-Command ssh-keygen -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $SshExe)    { Write-Warn 'ssh client not found on PATH - ssh_config validation will be skipped' }
if (-not $SshKeygen) { Write-Warn 'ssh-keygen not found on PATH - fingerprint/keypair checks will be skipped' }

if ($SshKeygen) {
    foreach ($k in $KeyFiles) {
        $fp = & $SshKeygen.Source -l -f $k.FullName 2>&1
        if ($LASTEXITCODE -eq 0) { Write-Detail "$($k.Name): $fp" }
        else { Write-Warn "$($k.Name): ssh-keygen could not read it ($fp)" }
    }
}

# --- matching private key --------------------------------------------------
$match = Find-MatchingPrivateKey -PublicKeys $KeyFiles -SshKeygenPath $(if ($SshKeygen) { $SshKeygen.Source } else { $null })
$PrivKey    = $null
$PrivKeyPub = $null
if ($match) {
    $PrivKey    = $match.PrivateKey
    $PrivKeyPub = $match.PublicKey
    Write-Ok "private key: $PrivKey (matches $($PrivKeyPub.Name) by $($match.MatchedBy))"
    if ($SshKeygen) {
        # -P '' keeps this non-interactive: a passphrase-protected key errors out
        # instead of blocking the script on a hidden prompt.
        & $SshKeygen.Source -y -P '' -f $PrivKey 2>&1 | Out-Null
        if ($LASTEXITCODE -ne 0) {
            Write-Warn 'private key is passphrase-protected - automatic login verification will fail, so expect the manual confirmation prompt'
        }
    }
} else {
    Write-Warn 'no matching private key found locally - key login cannot be auto-verified'
}

# --- install-docker.sh -----------------------------------------------------
$DockerScript = Join-Path $PSScriptRoot 'install-docker.sh'
$HaveDockerScript = Test-Path -LiteralPath $DockerScript
if ($HaveDockerScript) {
    if ((Get-Content -LiteralPath $DockerScript -TotalCount 1) -notmatch '^#!') { Write-Warn 'install-docker.sh has no shebang line' }
    Write-Ok 'install-docker.sh found'
} else {
    Write-Warn "install-docker.sh not found in $PSScriptRoot - it will not be copied"
    if ($InstallDocker) { throw '-InstallDocker needs install-docker.sh next to this script.' }
}
if ($InstallDocker -and $DockerMirror -ne 'none' -and $DockerMirror -notmatch '^https://[A-Za-z0-9.-]+(:\d+)?/?$') {
    throw "-DockerMirror must be an https://host URL or 'none' (got '$DockerMirror')."
}

# --- Posh-SSH --------------------------------------------------------------
# Import first and only fall back to Install-Module on failure: `Get-Module
# -ListAvailable` walks every path in PSModulePath and costs seconds on Windows.
try {
    Import-Module Posh-SSH -ErrorAction Stop
} catch {
    Write-Detail 'installing Posh-SSH module...'
    Install-Module -Force -Scope CurrentUser Posh-SSH
    Import-Module Posh-SSH
}
Write-Ok "Posh-SSH $((Get-Module Posh-SSH).Version) loaded"

# ===========================================================================
# Input (validated)
# ===========================================================================

Write-Section 'INPUT'

$SshDir     = Join-Path $HOME '.ssh'
$ConfigPath = Join-Path $SshDir 'config'

$Server = Resolve-Input -Provided $Server -Prompt '   Server IP or hostname' -Validator ${function:Test-ServerAddress}

$ServerAlias = Resolve-Input -Provided $ServerAlias -Prompt '   ssh config alias for this server' -Validator ${function:Test-SshAlias}

# An existing alias is a warning, not a rejection: re-provisioning a host you
# already have an entry for is legitimate, and the config step below leaves that
# entry alone rather than writing a duplicate.
$AliasExists = (Test-Path -LiteralPath $ConfigPath) -and
               (Select-String -LiteralPath $ConfigPath -Pattern "^\s*Host\s+.*\b$([regex]::Escape($ServerAlias))\b" -Quiet)
if ($AliasExists) { Write-Warn "'$ServerAlias' already appears in $ConfigPath - that entry will be left untouched" }

if ($SshPort -le 0) {
    $SshPort = [int](Read-Validated -Prompt '   new SSH port' -Validator ${function:Test-TcpPort} -Default "$InitialPort")
} else {
    $pp = Get-Problems (Test-TcpPort $SshPort)
    foreach ($i in $pp) { Write-Warn "-SshPort $SshPort : $i" }
    if (@($pp | Where-Object { $_ -match 'not a number|between 1 and 65535' }).Count -gt 0) { throw 'Invalid -SshPort value.' }
}
$PortChanging = ($SshPort -ne $InitialPort)
$UfwSshAction = if ($RateLimitSsh) { 'limit' } else { 'allow' }

# Reachability check - catches a typo'd address before any password is typed.
$probeMs = Measure-TcpConnect -ComputerName $Server -Port $InitialPort -TimeoutMs 4000
if ($probeMs -ge 0) { Write-Ok "${Server}:${InitialPort} reachable (${probeMs} ms)" }
else { Write-Warn "${Server}:${InitialPort} did not answer within 4s - continuing anyway" }

# Passwords are prompted AFTER the plan is confirmed, so nothing sensitive is typed
# for a run that gets abandoned - and the root password is checked by an actual
# login before provisioning starts.

# ===========================================================================
# Plan + confirmation
# ===========================================================================

$HardenSummary = @()
if (-not $KeepRootLogin)   { $HardenSummary += 'PermitRootLogin no' }
if (-not $KeepPasswordAuth){ $HardenSummary += 'PasswordAuthentication no' }
if (-not $SkipAllowUsers)  { $HardenSummary += "AllowUsers $NewUser" }
if ($PortChanging)         { $HardenSummary += "Port $InitialPort -> $SshPort" }
$HardenSummary += 'MaxAuthTries 3, LoginGraceTime 30, no X11/agent fwd, modern KEX/ciphers'

Write-Section 'PLAN'
Write-Field 'Target'        "root@${Server}:${InitialPort}"
Write-Field 'New user'      "$NewUser (sudo/wheel group)"
Write-Field 'Public keys'   ($KeyFiles.Name -join ', ')
Write-Field 'Private key'   $(if ($PrivKey) { $PrivKey } else { '<none found - login cannot be auto-verified>' }) $(if ($PrivKey) { 'White' } else { 'Yellow' })
Write-Field 'Docker script' $(if ($HaveDockerScript) { "install-docker.sh -> /home/$NewUser/install-docker.sh" } else { '<not found - skipped>' }) $(if ($HaveDockerScript) { 'White' } else { 'Yellow' })
Write-Field 'SSH port'      $(if ($PortChanging) { "$InitialPort -> $SshPort" } else { "$SshPort (unchanged)" })
foreach ($h in $HardenSummary) { Write-Detail $h }
Write-Field 'Firewall'      $(if ($SkipFirewall)    { 'skipped' } else { "ufw: deny incoming, $UfwSshAction $SshPort/tcp$(if ($ExtraPorts) { ", allow $($ExtraPorts -join '/')" })" })
Write-Field 'SSH rate limit' $(if ($SkipFirewall) { 'n/a (firewall skipped)' } elseif ($RateLimitSsh) { 'ufw limit on the SSH port' } else { 'off (-RateLimitSsh to enable)' })
if (-not $SkipFirewall -and $PortChanging) { Write-Detail "port $InitialPort stays open until key login on $SshPort is verified, then closes" }
Write-Field 'fail2ban'      $(if ($InstallFail2ban) { "install + sshd jail on port $SshPort" } else { 'off (-InstallFail2ban to enable)' })
Write-Field 'Auto updates'  $(if ($SkipAutoUpdates) { 'skipped' } else { 'unattended-upgrades (security)' })
Write-Field 'Kernel'        $(if ($SkipSysctl)      { 'skipped' } else { 'sysctl network + ASLR hardening' })
Write-Field 'Docker'        $(if ($InstallDocker) { "install now (registry mirror: $DockerMirror)" } else { 'copy script only (-InstallDocker to run it)' })
Write-Field 'ssh alias'     "$ServerAlias -> $ConfigPath"
Write-Rule

if ($DryRun) {
    Write-Host ''
    Write-Skip 'dry run - stopping before any server change'
    Write-Host ''
    exit 0
}

if (-not $Yes) {
    Write-Host ''
    $go = Read-Host '   Proceed? [y/N]'
    if ($go -notin @('y', 'Y', 'yes', 'YES')) {
        Write-Host ''
        Write-Skip 'aborted by user - no changes made'
        exit 0
    }
}

# ===========================================================================
# Provision
# ===========================================================================

$KeyLoginOk    = $false
$NewPortOk     = $false
$HardenState      = 'not attempted'
$HardeningApplied = $false
$ModeText         = 'classic service'
$FirewallState = 'skipped'
$Fail2banState = 'skipped'
$UpdatesState  = 'skipped'
$SysctlState   = 'skipped'
$DockerState   = 'not installed (script copied)'
$ConfigState   = 'not reached'
$RolledBack    = $false
$EffectivePort = $InitialPort

try {
    Write-Section 'PROVISIONING'

    # The root password is verified by logging in, and a bad or empty one re-prompts
    # rather than aborting the run.
    $SessionId = (Connect-AsRoot -ComputerName $Server -Port $InitialPort).SessionId

    $osText = Get-RemoteText (Invoke-Remote -Command '. /etc/os-release 2>/dev/null && echo "$PRETTY_NAME" || uname -sr' -Label 'detect os' -AllowFail)
    if ($osText) { Write-Detail "remote os: $osText" }
    $amRoot = Get-RemoteText (Invoke-Remote -Command 'id -u' -Label 'confirm uid 0')
    if ($amRoot -ne '0') { throw "Connected account is not root (uid=$amRoot)." }
    Write-Ok 'running as uid 0'

    # Only now ask for the new user's password - access is proven, so a typo here
    # costs a re-prompt instead of a wasted run.
    Write-Host ''
    $PlainPass = Read-PasswordTwice -Prompt "   password for '$NewUser' (used for sudo)"
    # Base64 so the cleartext never lands in the remote argv (visible via `ps`) and
    # so quotes or shell metacharacters cannot break out of the command. The old
    # `echo 'user:pass' | chpasswd` failed both of these.
    $PassB64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes("${NewUser}:${PlainPass}"))
    $PlainPass = $null
    Remove-Variable PlainPass -ErrorAction SilentlyContinue

    # -- 1. user ------------------------------------------------------------
    Write-Step "Creating user '$NewUser'"
    $existed = Get-RemoteText (Invoke-Remote -Command "id -u '$NewUser' >/dev/null 2>&1 && echo yes || echo no" -Label "check user $NewUser")
    if ($existed -eq 'yes') { Write-Detail 'user already exists - reusing it' }
    else {
        Invoke-Remote -Command "useradd -m -s /bin/bash '$NewUser'" -Label "useradd $NewUser" | Out-Null
        Write-Detail 'account created'
    }
    Invoke-Remote -Command "printf %s '$PassB64' | base64 -d | chpasswd" -Secret | Out-Null
    $PassB64 = $null
    Remove-Variable PassB64 -ErrorAction SilentlyContinue
    Write-Detail 'password set'

    # 'sudo' on Debian/Ubuntu, 'wheel' on RHEL-likes.
    $grp = Get-RemoteText (Invoke-Remote -Command "if getent group sudo >/dev/null; then usermod -aG sudo '$NewUser'; echo sudo; else usermod -aG wheel '$NewUser'; echo wheel; fi" -Label "add $NewUser to admin group")
    Write-Detail "added to group '$grp'"
    $checkUser = Get-RemoteText (Invoke-Remote -Command "id -nG '$NewUser'" -Label 'verify group membership')
    if ($checkUser -notmatch "\b$grp\b") { Write-Warn "'$NewUser' does not appear to be in the '$grp' group" }
    Write-Ok "user '$NewUser' ready (groups: $checkUser)"

    # -- 2. ~/.ssh ----------------------------------------------------------
    Write-Step 'Preparing ~/.ssh'
    Invoke-Remote -Command "install -d -m 700 -o '$NewUser' -g '$NewUser' /home/$NewUser/.ssh" -Label 'create ~/.ssh (700)' | Out-Null
    $sshDirStat = Get-RemoteText (Invoke-Remote -Command "stat -c '%a %U:%G' /home/$NewUser/.ssh" -Label 'verify ~/.ssh perms')
    if ($sshDirStat -ne "700 ${NewUser}:${NewUser}") { Write-Warn "unexpected ~/.ssh ownership/mode: $sshDirStat" }
    Write-Ok "~/.ssh -> $sshDirStat"

    # -- 3. keys ------------------------------------------------------------
    Write-Step "Installing public keys ($($KeyFiles.Count))"
    $AppendKeyScript = @'
set -e
AK='{1}'
TMP=$(mktemp)
printf %s '{0}' | base64 -d | tr -d '\r' > "$TMP"
touch "$AK"
while IFS= read -r line; do
  case "$line" in ''|'#'*) continue ;; esac
  if grep -qxF "$line" "$AK"; then
    echo "already present"
  else
    printf '%s\n' "$line" >> "$AK"
    echo "added"
  fi
done < "$TMP"
rm -f "$TMP"
chown {2}:{2} "$AK"
chmod 600 "$AK"
'@
    foreach ($Key in $KeyFiles) {
        $b64 = [Convert]::ToBase64String([IO.File]::ReadAllBytes($Key.FullName))
        $r = Invoke-Remote -Command ($AppendKeyScript -f $b64, "/home/$NewUser/.ssh/authorized_keys", $NewUser) `
                           -Label "append $($Key.Name) to authorized_keys"
        Write-Detail "$($Key.Name): $(Get-RemoteText $r)"
    }
    $akCheck = Get-RemoteText (Invoke-Remote -Command "stat -c '%a %U:%G' /home/$NewUser/.ssh/authorized_keys; grep -cvE '^[[:space:]]*(#|$)' /home/$NewUser/.ssh/authorized_keys" -Label 'verify authorized_keys')
    $akParts = @($akCheck -split "`n" | ForEach-Object { $_.Trim() })
    if ($akParts[0] -ne "600 ${NewUser}:${NewUser}") { Write-Warn "unexpected authorized_keys ownership/mode: $($akParts[0])" }
    if ([int]$akParts[1] -lt $KeyFiles.Count) { Write-Warn "expected at least $($KeyFiles.Count) key lines, found $($akParts[1])" }
    Write-Ok "authorized_keys -> $($akParts[0]), $($akParts[1]) key line(s)"

    # -- 4. install-docker.sh ----------------------------------------------
    Write-Step 'Copying install-docker.sh'
    if ($HaveDockerScript) {
        $remoteSha = Send-RemoteFile -LocalPath $DockerScript -RemotePath "/home/$NewUser/install-docker.sh" -Mode '755' -Owner "${NewUser}:${NewUser}"
        # Compare against the LF-normalised local content, since CR is stripped on arrival.
        $lfBytes = [Text.Encoding]::UTF8.GetBytes(((Get-Content -Raw -LiteralPath $DockerScript) -replace "`r`n", "`n"))
        $sha = [Security.Cryptography.SHA256]::Create()
        $expected = ([BitConverter]::ToString($sha.ComputeHash($lfBytes)) -replace '-', '').ToLower()
        $sha.Dispose()
        if ($remoteSha -eq $expected) { Write-Detail "sha256 verified: $($remoteSha.Substring(0,16))..." }
        else { Write-Warn "sha256 mismatch (remote $($remoteSha.Substring(0,16))... vs expected $($expected.Substring(0,16))...)" }

        $syn = Invoke-Remote -Command "bash -n /home/$NewUser/install-docker.sh" -Label 'bash -n install-docker.sh' -AllowFail
        if ($syn.ExitStatus -eq 0) { Write-Detail 'bash -n: syntax ok' } else { Write-Warn 'install-docker.sh failed bash -n on the server' }
        Write-Ok "/home/$NewUser/install-docker.sh (755, owned by $NewUser)"
    } else {
        Write-Skip "install-docker.sh not found in $PSScriptRoot"
    }

    # -- 5. verify key login on the CURRENT port ---------------------------
    Write-Step "Verifying key login as '$NewUser' on port $InitialPort"
    if ($PrivKey) {
        Write-Detail "using $PrivKey"
        $KeyLoginOk = Test-KeyLogin -ServerName $Server -UserName $NewUser -KeyFile $PrivKey -Port $InitialPort
    } else {
        Write-Warn 'no matching private key found locally - cannot auto-verify'
    }
    if ($KeyLoginOk) { Write-Ok "key login works on port $InitialPort" }
    else             { Write-Warn "could not confirm key login on port $InitialPort" }

    # Decide, once, whether locking things down is safe.
    $SafeToLockDown = $KeyLoginOk
    if (-not $SafeToLockDown -and -not ($KeepRootLogin -and $KeepPasswordAuth)) {
        Write-Host ''
        Write-Host '   ###########################################################' -ForegroundColor Red
        Write-Host '   #  WARNING: key-based login was NOT verified.             #' -ForegroundColor Red
        Write-Host '   #  Disabling root login / password auth, or moving the    #' -ForegroundColor Red
        Write-Host '   #  SSH port, may LOCK YOU OUT of this server.             #' -ForegroundColor Red
        Write-Host '   ###########################################################' -ForegroundColor Red
        Write-Host '   Verify in another terminal first:' -ForegroundColor Yellow
        Write-Host "     ssh -p $InitialPort -i <private-key> $NewUser@$Server" -ForegroundColor White
        Write-Host ''
        $answer = Read-Host "   Type 'yes' to harden anyway, anything else to skip all SSH lockdown"
        if ($answer -eq 'yes') {
            Write-LogLine '  user confirmed hardening despite unverified key login'
            $SafeToLockDown = $true
        }
    }

    # -- 6. firewall (BEFORE the port move, so the new port is already open) --
    Write-Step 'Configuring firewall (ufw)'
    if ($SkipFirewall) {
        Write-Skip 'skipped (-SkipFirewall)'
    } else {
        # Rate limiting applies to the SSH ports ONLY. 'ufw limit' drops a source
        # after 6 connections in 30s, which is a sane brute-force brake for SSH but
        # would throttle ordinary browsing if applied to 80/443.
        $sshPorts   = @("$InitialPort", "$SshPort") | Select-Object -Unique
        $extraOpen  = @($ExtraPorts | ForEach-Object { "$_" }) | Select-Object -Unique
        $ufwAllow   = @($sshPorts + $extraOpen) | Select-Object -Unique
        $UfwScript = @'
set -e
export DEBIAN_FRONTEND=noninteractive
if ! command -v ufw >/dev/null 2>&1; then
  apt-get update -y >/dev/null
  apt-get install -y ufw >/dev/null
  echo "installed ufw"
fi
ufw default deny incoming >/dev/null
ufw default allow outgoing >/dev/null
# Unquoted expansion so an empty list iterates zero times instead of being a syntax error.
SSH_PORTS="{0}"
EXTRA_PORTS="{2}"
for p in $SSH_PORTS; do
  ufw {1} "$p"/tcp >/dev/null
  echo "{1} $p/tcp (ssh)"
done
for p in $EXTRA_PORTS; do
  ufw allow "$p"/tcp >/dev/null
  echo "allow $p/tcp"
done
ufw --force enable >/dev/null
ufw status verbose | head -n 20
'@
        Show-RemoteOutput (Invoke-Remote -Command ($UfwScript -f ($sshPorts -join ' '), $UfwSshAction, ($extraOpen -join ' ')) `
                                         -Label "ufw: deny incoming, $UfwSshAction $($sshPorts -join '/')" -TimeoutSec 300)
        $FirewallState = "enabled (ssh $UfwSshAction $($sshPorts -join ','); open: $($ufwAllow -join ', '))"
        Write-Ok $FirewallState
        if (-not $RateLimitSsh) { Write-Detail 'ssh rate limiting is off - enable with -RateLimitSsh' }
        Write-Detail 'note: Docker publishes container ports straight into iptables and bypasses ufw'
    }

    # -- 7. sshd hardening --------------------------------------------------
    Write-Step 'Hardening sshd'
    if (-not $SafeToLockDown -and -not $PortChanging) {
        Write-Skip 'skipped - key login unverified and no port change requested'
        $HardenState = 'skipped (unverified key login)'
    } else {
        # Back up all of /etc/ssh so a failed lockdown can be undone automatically.
        $BackupTar = "/root/sshd-backup-$stamp.tar.gz"
        Invoke-Remote -Command "tar czf '$BackupTar' -C / etc/ssh" -Label "backup /etc/ssh -> $BackupTar" | Out-Null
        Write-Detail "backup: $BackupTar"

        # Post-quantum key exchange first (OpenSSH 9.0+ sntrup761, 9.9+ mlkem768),
        # then the classic set. An algorithm name this sshd does not know makes
        # `sshd -t` fail, so keep only the ones `ssh -Q` reports.
        $want = @{
            kex    = @('mlkem768x25519-sha256', 'sntrup761x25519-sha512', 'sntrup761x25519-sha512@openssh.com',
                       'curve25519-sha256', 'curve25519-sha256@libssh.org',
                       'diffie-hellman-group-exchange-sha256', 'diffie-hellman-group16-sha512')
            cipher = @('chacha20-poly1305@openssh.com', 'aes256-gcm@openssh.com', 'aes128-gcm@openssh.com',
                       'aes256-ctr', 'aes192-ctr', 'aes128-ctr')
            mac    = @('hmac-sha2-512-etm@openssh.com', 'hmac-sha2-256-etm@openssh.com', 'umac-128-etm@openssh.com')
        }
        $have = @{}
        foreach ($q in 'kex', 'cipher', 'mac') {
            $r = Invoke-Remote -Command "ssh -Q $q" -Label "ssh -Q $q" -AllowFail
            $have[$q] = @(@($r.Output) | ForEach-Object { "$_".Trim() } | Where-Object { $_ })
        }
        $pick = {
            param($k)
            if ($have[$k].Count -eq 0) { return ($want[$k] | Where-Object { $_ -notmatch 'mlkem|sntrup' }) -join ',' }
            return (@($want[$k] | Where-Object { $have[$k] -contains $_ })) -join ','
        }
        $KexList = & $pick 'kex'; $CipherList = & $pick 'cipher'; $MacList = & $pick 'mac'
        if (-not $KexList -or -not $CipherList -or -not $MacList) { throw 'Server OpenSSH supports none of the preferred algorithms in one class - refusing to write an unusable config.' }
        Write-Detail "kex: $KexList"

        $conf = @(
            "# Managed by new-server-ssh-config.ps1 - $stamp",
            "Port $SshPort",
            'PubkeyAuthentication yes',
            'PermitEmptyPasswords no',
            'KbdInteractiveAuthentication no',
            'UsePAM yes',
            'MaxAuthTries 3',
            'MaxSessions 10',
            'LoginGraceTime 30',
            'X11Forwarding no',
            'AllowAgentForwarding no',
            # AllowTcpForwarding is deliberately left ON - SSH tunnels rely on it.
            'AllowTcpForwarding yes',
            'ClientAliveInterval 300',
            'ClientAliveCountMax 2',
            'IgnoreRhosts yes',
            'HostbasedAuthentication no',
            'PermitUserEnvironment no',
            'LogLevel VERBOSE',
            '',
            '# Modern algorithms only, filtered to what this OpenSSH build supports.',
            "KexAlgorithms $KexList",
            "Ciphers $CipherList",
            "MACs $MacList"
        )
        if (-not $KeepRootLogin -and $SafeToLockDown)    { $conf += 'PermitRootLogin no' }
        if (-not $KeepPasswordAuth -and $SafeToLockDown) { $conf += 'PasswordAuthentication no' }
        if (-not $SkipAllowUsers -and $SafeToLockDown)   { $conf += "AllowUsers $NewUser" }

        # Old directives elsewhere would win under sshd's first-value-wins rule, so
        # comment out every managed key in the main file and in existing drop-ins
        # (cloud images ship a 50-cloud-init.conf that sets PasswordAuthentication).
        $managedKeys = 'Port|PermitRootLogin|PasswordAuthentication|PubkeyAuthentication|PermitEmptyPasswords|KbdInteractiveAuthentication|MaxAuthTries|LoginGraceTime|X11Forwarding|AllowAgentForwarding|AllowTcpForwarding|ClientAliveInterval|ClientAliveCountMax|AllowUsers|KexAlgorithms|Ciphers|MACs'
        $NeutraliseScript = @'
set -e
for f in /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf; do
  [ -f "$f" ] || continue
  case "$f" in */99-hardening.conf) continue ;; esac
  if grep -qE '^[[:space:]]*({0})[[:space:]]' "$f"; then
    # '@' delimiter, not '|': the substituted key list is itself full of '|'.
    sed -i -E 's@^([[:space:]]*({0})[[:space:]].*)@#\1@' "$f"
    echo "neutralised managed directives in $f"
  fi
done
mkdir -p /etc/ssh/sshd_config.d
if ! grep -qE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/\*\.conf' /etc/ssh/sshd_config; then
  sed -i '1i Include /etc/ssh/sshd_config.d/*.conf' /etc/ssh/sshd_config
  echo "added Include directive to /etc/ssh/sshd_config"
fi
'@
        Show-RemoteOutput (Invoke-Remote -Command ($NeutraliseScript -f $managedKeys) -Label 'neutralise conflicting sshd directives')

        Send-RemoteContent -Content ($conf -join "`n") -RemotePath '/etc/ssh/sshd_config.d/99-hardening.conf' `
                           -Mode '600' -Label 'write 99-hardening.conf'
        Write-Detail 'wrote /etc/ssh/sshd_config.d/99-hardening.conf'

        # Ubuntu 22.10+ socket-activates sshd, and in that mode the Port directive in
        # sshd_config is IGNORED - the listening port comes from ssh.socket.
        # NOTE: no socket handling here - it is done together with the restart
        # below, because the two decisions are the same decision.

        # In socket-activated mode (Ubuntu 24.04) ssh.service never ran, so its
        # RuntimeDirectory /run/sshd may not exist and `sshd -t` fails with
        # "Missing privilege separation directory".
        Invoke-Remote -Command 'mkdir -p /run/sshd && chmod 755 /run/sshd; SSHD=$(command -v sshd || echo /usr/sbin/sshd); "$SSHD" -t' -Label 'sshd -t (validate config)' | Out-Null
        Write-Detail 'sshd -t: config valid'

        # Ubuntu 22.10+ (including 24.04 LTS) listens through ssh.socket by default.
        # In that mode the Port directive in sshd_config is IGNORED - the listening
        # port comes from the socket unit - and starting ssh.service alongside the
        # socket makes a second sshd fight for the same port. So: pick ONE mode.
        $RestartScript = @'
set -e
PORT={0}

# Unit name: 'ssh' on Debian/Ubuntu, 'sshd' on RHEL-likes.
SVC=""
for s in ssh sshd; do
  if systemctl cat "$s".service >/dev/null 2>&1; then SVC="$s"; break; fi
done
[ -n "$SVC" ] || SVC=ssh

# Ground truth for "am I socket activated": is the socket actually listening?
# ('is-enabled' alone can report 'static' and exit 0, which is not the same thing.)
SOCKET=""
for s in ssh.socket sshd.socket; do
  systemctl cat "$s" >/dev/null 2>&1 || continue
  if systemctl is-active "$s" >/dev/null 2>&1 || systemctl is-enabled "$s" 2>/dev/null | grep -qx enabled; then
    SOCKET="$s"; break
  fi
done

if [ -n "$SOCKET" ]; then
  mkdir -p "/etc/systemd/system/$SOCKET.d"
  printf '[Socket]\nListenStream=\nListenStream=%s\n' "$PORT" > "/etc/systemd/system/$SOCKET.d/override.conf"
  systemctl daemon-reload
  # KillMode=process on the Debian unit means established sessions survive this.
  systemctl stop "$SVC".service 2>/dev/null || true
  systemctl restart "$SOCKET"
  echo "socket activation: $SOCKET -> port $PORT (sshd_config Port is ignored in this mode)"
  echo "MODE=socket"
else
  rm -f /etc/systemd/system/ssh.socket.d/override.conf /etc/systemd/system/sshd.socket.d/override.conf 2>/dev/null || true
  systemctl daemon-reload
  systemctl restart "$SVC".service
  echo "classic mode: restarted $SVC.service (port from sshd_config)"
  echo "MODE=service"
fi

sleep 1
if ss -lnt 2>/dev/null | grep -qE "[:.]$PORT[[:space:]]"; then
  echo "confirmed: listening on port $PORT"
else
  echo "WARNING: nothing is listening on port $PORT"
  ss -lntp 2>/dev/null | grep -i sshd || true
fi
'@
        $restartOut = Invoke-Remote -Command ($RestartScript -f $SshPort) -Label 'restart sshd (socket-aware)'
        Show-RemoteOutput $restartOut
        $SocketMode = ((Get-RemoteText $restartOut) -match '(?m)^MODE=socket')

        # In socket mode `sshd -T` still reports the sshd_config Port, which is not
        # the port anything is listening on - so read the port from ss instead.
        # Filter client-side and keep stderr: `2>/dev/null ... || echo unknown` used to
        # report a bare 'unknown' with the actual reason discarded.
        $effRaw = Invoke-Remote -Command 'SSHD=$(command -v sshd || echo /usr/sbin/sshd); "$SSHD" -T 2>&1' -Label 'read effective sshd config' -AllowFail
        if ($effRaw.ExitStatus -ne 0) {
            Write-Warn "sshd -T failed (exit $($effRaw.ExitStatus)) - effective-config readout unavailable:"
            foreach ($l in (@($effRaw.Output) + @($effRaw.Error))) { if ("$l".Trim()) { Write-Detail "$l".Trim() } }
        } else {
            foreach ($l in @($effRaw.Output)) {
                if ("$l" -match '^(port|permitrootlogin|passwordauthentication|permitemptypasswords|maxauthtries|allowusers)\s') { Write-Detail "$l".Trim() }
            }
        }
        $listening = Get-RemoteText (Invoke-Remote -Command "ss -lnt 2>/dev/null | awk 'NR>1 {print `$4}' | sed 's/.*[:.]//' | sort -un | tr '\n' ' '" -Label 'listening tcp ports' -AllowFail)
        Write-Detail "listening tcp ports: $listening"
        if ($SocketMode) { Write-Detail 'ssh is socket-activated; port comes from the socket unit, not sshd_config' }

        $ModeText = if ($SocketMode) { 'socket-activated' } else { 'classic service' }
        $listeningPorts = @(($listening -split '\s+') | Where-Object { $_ -match '^\d+$' })
        if ($listeningPorts -contains "$SshPort") {
            $EffectivePort = $SshPort
        } else {
            Write-Warn "port $SshPort is not in the listening set ($listening) - leaving the recorded port at $EffectivePort"
        }
        $HardeningApplied = $true
        $HardenState = "applied ($ModeText)"
        Write-Ok "sshd hardening applied ($ModeText), sshd on port $EffectivePort"
    }

    # -- 8. verify login on the NEW port, roll back if it fails --------------
    Write-Step "Verifying key login on port $SshPort"
    if (-not $HardeningApplied) {
        Write-Skip 'nothing to verify - hardening was skipped'
        $EffectivePort = $InitialPort
    } elseif (-not $PrivKey) {
        Write-Warn "no private key locally - CANNOT verify port $SshPort; keeping the root session open is your safety net"
        $HardenState = "applied but UNVERIFIED ($ModeText)"
    } else {
        $NewPortOk = Test-KeyLogin -ServerName $Server -UserName $NewUser -KeyFile $PrivKey -Port $SshPort
        if ($NewPortOk) {
            Write-Ok "key login as '$NewUser' works on port $SshPort"
            $EffectivePort = $SshPort
            $HardenState = "verified ($ModeText)"
        } else {
            Write-Err "key login on port $SshPort FAILED - rolling back sshd to the previous configuration"
            # Mirror the restart logic exactly: dropping the socket override without
            # restarting the socket would leave nothing listening on either port.
            $RollbackScript = @'
set -e
PORT={1}
rm -f /etc/ssh/sshd_config.d/99-hardening.conf
rm -rf /etc/systemd/system/ssh.socket.d /etc/systemd/system/sshd.socket.d
tar xzf '{0}' -C /
systemctl daemon-reload

SVC=""
for s in ssh sshd; do
  if systemctl cat "$s".service >/dev/null 2>&1; then SVC="$s"; break; fi
done
[ -n "$SVC" ] || SVC=ssh

SOCKET=""
for s in ssh.socket sshd.socket; do
  systemctl cat "$s" >/dev/null 2>&1 || continue
  if systemctl is-active "$s" >/dev/null 2>&1 || systemctl is-enabled "$s" 2>/dev/null | grep -qx enabled; then
    SOCKET="$s"; break
  fi
done

if [ -n "$SOCKET" ]; then
  systemctl stop "$SVC".service 2>/dev/null || true
  systemctl restart "$SOCKET"
  echo "restored /etc/ssh from {0} and restarted $SOCKET"
else
  systemctl restart "$SVC".service
  echo "restored /etc/ssh from {0} and restarted $SVC.service"
fi

sleep 1
if ss -lnt 2>/dev/null | grep -qE "[:.]$PORT[[:space:]]"; then
  echo "confirmed: listening again on port $PORT"
else
  echo "WARNING: nothing is listening on port $PORT after rollback"
  ss -lntp 2>/dev/null | grep -i sshd || true
fi
'@
            Show-RemoteOutput (Invoke-Remote -Command ($RollbackScript -f $BackupTar, $InitialPort) -Label 'ROLLBACK sshd config')
            $RolledBack = $true
            $HardenState = "ROLLED BACK (login on $SshPort failed)"
            $EffectivePort = $InitialPort
            $SshPort = $InitialPort
            Write-Warn 'sshd was restored to its previous configuration - the server is still reachable as before'
        }
    }

    # Now that the new port is proven, close the old one.
    if (-not $SkipFirewall -and $PortChanging -and $NewPortOk -and -not $RolledBack) {
        # Must name the same action the rule was created with, or the delete is a no-op.
        Show-RemoteOutput (Invoke-Remote -Command "ufw delete $UfwSshAction $InitialPort/tcp || true; ufw status" -Label "close old port $InitialPort" -AllowFail)
        $FirewallState = "enabled (ssh $UfwSshAction $SshPort; open: $(@(@("$SshPort") + $ExtraPorts) -join ', '))"
        Write-Ok "closed port $InitialPort in ufw"
    }

    # -- 9. fail2ban --------------------------------------------------------
    Write-Step 'Installing fail2ban'
    if (-not $InstallFail2ban) {
        Write-Skip 'not requested (-InstallFail2ban to enable)'
    } else {
        $jail = @(
            '# Managed by new-server-ssh-config.ps1',
            '[sshd]',
            'enabled  = true',
            "port     = $EffectivePort",
            'filter   = sshd',
            # journald is the only reliable log source on minimal Ubuntu 24.04 images,
            # where /var/log/auth.log may not exist at all.
            'backend  = systemd',
            'maxretry = 5',
            'findtime = 10m',
            'bantime  = 1h'
        )
        Invoke-Remote -Command 'export DEBIAN_FRONTEND=noninteractive; command -v fail2ban-server >/dev/null 2>&1 || { apt-get update -y >/dev/null && apt-get install -y fail2ban >/dev/null; }' -Label 'apt install fail2ban' -TimeoutSec 420 | Out-Null
        Send-RemoteContent -Content ($jail -join "`n") -RemotePath '/etc/fail2ban/jail.d/sshd.local' -Label 'write fail2ban sshd jail'
        Show-RemoteOutput (Invoke-Remote -Command 'systemctl enable --now fail2ban >/dev/null 2>&1; systemctl restart fail2ban; sleep 2; fail2ban-client status sshd 2>&1 | head -n 6' -Label 'enable + check fail2ban' -AllowFail)
        $Fail2banState = "active (sshd jail on port $EffectivePort)"
        Write-Ok $Fail2banState
    }

    # -- 10. unattended security updates ------------------------------------
    Write-Step 'Enabling automatic security updates'
    if ($SkipAutoUpdates) {
        Write-Skip 'skipped (-SkipAutoUpdates)'
    } else {
        Invoke-Remote -Command 'export DEBIAN_FRONTEND=noninteractive; apt-get install -y unattended-upgrades apt-listchanges >/dev/null' -Label 'apt install unattended-upgrades' -TimeoutSec 420 | Out-Null
        $auto = @(
            'APT::Periodic::Update-Package-Lists "1";',
            'APT::Periodic::Unattended-Upgrade "1";',
            'APT::Periodic::AutocleanInterval "7";'
        )
        Send-RemoteContent -Content ($auto -join "`n") -RemotePath '/etc/apt/apt.conf.d/20auto-upgrades' -Label 'write 20auto-upgrades'
        Show-RemoteOutput (Invoke-Remote -Command 'systemctl enable --now unattended-upgrades >/dev/null 2>&1; systemctl is-active unattended-upgrades' -Label 'enable unattended-upgrades' -AllowFail)
        $UpdatesState = 'unattended-upgrades enabled'
        Write-Ok $UpdatesState
    }

    # -- 11. kernel / sysctl ------------------------------------------------
    Write-Step 'Applying kernel network hardening'
    if ($SkipSysctl) {
        Write-Skip 'skipped (-SkipSysctl)'
    } else {
        # net.ipv4.ip_forward is deliberately NOT touched: Docker and any SSH/proxy
        # tunnelling on this box need forwarding left as-is.
        $sysctl = @(
            '# Managed by new-server-ssh-config.ps1',
            'net.ipv4.conf.all.rp_filter = 1',
            'net.ipv4.conf.default.rp_filter = 1',
            'net.ipv4.conf.all.accept_source_route = 0',
            'net.ipv4.conf.default.accept_source_route = 0',
            'net.ipv6.conf.all.accept_source_route = 0',
            'net.ipv4.conf.all.accept_redirects = 0',
            'net.ipv4.conf.default.accept_redirects = 0',
            'net.ipv6.conf.all.accept_redirects = 0',
            'net.ipv4.conf.all.secure_redirects = 0',
            'net.ipv4.conf.all.send_redirects = 0',
            'net.ipv4.conf.default.send_redirects = 0',
            'net.ipv4.conf.all.log_martians = 1',
            'net.ipv4.icmp_echo_ignore_broadcasts = 1',
            'net.ipv4.icmp_ignore_bogus_error_responses = 1',
            'net.ipv4.tcp_syncookies = 1',
            'kernel.randomize_va_space = 2',
            'fs.protected_hardlinks = 1',
            'fs.protected_symlinks = 1'
        )
        Send-RemoteContent -Content ($sysctl -join "`n") -RemotePath '/etc/sysctl.d/99-hardening.conf' -Label 'write sysctl hardening'
        $sy = Invoke-Remote -Command 'sysctl --system 2>&1 | grep -iE "^(sysctl: )?(error|cannot)" || echo "applied cleanly"' -Label 'sysctl --system' -AllowFail
        Show-RemoteOutput $sy
        $SysctlState = 'applied'
        Write-Ok 'sysctl hardening applied'
    }

    # -- 12. docker ---------------------------------------------------------
    Write-Step 'Installing Docker'
    if (-not $InstallDocker) {
        Write-Skip "not requested - run later with: ssh $ServerAlias 'sudo ./install-docker.sh'"
    } else {
        $mirrorEnv = if ($DockerMirror -eq 'none') { '' } else { "REGISTRY_MIRROR='$DockerMirror' " }
        $d = Invoke-Remote -Command "${mirrorEnv}DOCKER_USER='$NewUser' bash /home/$NewUser/install-docker.sh > /root/install-docker.log 2>&1; rc=`$?; tail -n 12 /root/install-docker.log; exit `$rc" `
                           -Label 'install-docker.sh' -TimeoutSec 900 -AllowFail
        Show-RemoteOutput $d
        # A failed Docker install must not abort the run: sshd is already moved, and
        # the local ~/.ssh/config entry and summary still have to be written.
        if ($d.ExitStatus -ne 0) {
            $DockerState = "install FAILED (exit $($d.ExitStatus)) - see /root/install-docker.log on the server"
            Write-Warn $DockerState
        } else {
            $DockerState = (Get-RemoteText (Invoke-Remote -Command "docker --version" -Label 'docker --version' -AllowFail))
            Write-Ok $DockerState
        }
    }
}
catch {
    Write-Host ''
    Write-Err $_.Exception.Message
    Write-LogLine "FATAL: $($_.Exception.Message)"
    Write-LogLine ($_.ScriptStackTrace)
    if ($Script:LogPath) { Write-Host "   Full transcript: $Script:LogPath" -ForegroundColor DarkGray }
    throw
}
finally {
    if ($null -ne $SessionId) {
        Remove-SSHSession -SessionId $SessionId -ErrorAction SilentlyContinue | Out-Null
        Write-LogLine "  closed session $SessionId"
    }
}

# ===========================================================================
# 13. Local ~/.ssh/config
# ===========================================================================

Write-Step "Updating $ConfigPath"

# Last line of defence against writing an entry that points at a dead port: the
# recorded port must be the port hardening actually moved sshd to.
if ($HardeningApplied -and -not $RolledBack -and $EffectivePort -ne $SshPort) {
    Write-Warn "recorded port ($EffectivePort) does not match the hardened port ($SshPort) - check the server before trusting this entry"
}
if (-not (Test-Path -LiteralPath $SshDir))     { New-Item -ItemType Directory -Path $SshDir -Force | Out-Null }
if (-not (Test-Path -LiteralPath $ConfigPath)) { New-Item -ItemType File -Path $ConfigPath -Force | Out-Null }

$ConfigBackup = "$ConfigPath.bak.$stamp"
Copy-Item -LiteralPath $ConfigPath -Destination $ConfigBackup -Force
Write-Detail "backup: $ConfigBackup"

$aliasPattern = "^\s*Host\s+$([regex]::Escape($ServerAlias))\s*$"
if (Select-String -LiteralPath $ConfigPath -Pattern $aliasPattern -Quiet) {
    Write-Warn "Host '$ServerAlias' already in $ConfigPath - not adding a duplicate"
    $ConfigState = 'existing entry left untouched'
} else {
    $lines = @("Host $ServerAlias", "    HostName $Server", "    User $NewUser", "    Port $EffectivePort")
    if ($PrivKey) {
        $lines += "    IdentityFile `"$PrivKey`""
        $lines += '    IdentitiesOnly yes'
    } else {
        $lines += '    # IdentityFile <path to your private key>'
    }
    $entry = ($lines -join "`r`n") + "`r`n"

    # Add-Content with no leading newline glued the entry onto the previous line
    # when the file did not already end in one.
    $existing = Get-Content -Raw -LiteralPath $ConfigPath -ErrorAction SilentlyContinue
    if ($null -eq $existing) { $existing = '' }
    $prefix = if ($existing.Length -gt 0 -and -not $existing.EndsWith("`n")) { "`r`n" } else { '' }

    Add-Content -LiteralPath $ConfigPath -Value ($prefix + $entry) -NoNewline
    foreach ($l in $lines) { Write-Detail $l }
    $ConfigState = 'entry added'
}

# --- validate the resulting file ------------------------------------------
$ConfigValid = $true
$hostHits = @(Select-String -LiteralPath $ConfigPath -Pattern $aliasPattern)
if ($hostHits.Count -ne 1) {
    Write-Warn "expected exactly 1 'Host $ServerAlias' line, found $($hostHits.Count)"
    $ConfigValid = $false
}

if ($SshExe) {
    # `ssh -G` fully parses the config and prints the effective settings without
    # connecting - the real test that the file is well-formed and the entry works.
    $g = & $SshExe.Source -G $ServerAlias 2>&1
    if ($LASTEXITCODE -ne 0) {
        Write-Err "ssh -G $ServerAlias failed - config file may be malformed:"
        foreach ($l in @($g)) { Write-Host "         $l" -ForegroundColor DarkRed }
        $ConfigValid = $false
    } else {
        $eff = @{}
        foreach ($line in @($g)) {
            $p = "$line".Trim() -split '\s+', 2
            if ($p.Count -eq 2 -and -not $eff.ContainsKey($p[0])) { $eff[$p[0]] = $p[1] }
        }
        foreach ($c in @(
            @{ Key = 'hostname'; Expected = $Server },
            @{ Key = 'user';     Expected = $NewUser },
            @{ Key = 'port';     Expected = "$EffectivePort" }
        )) {
            if ($eff[$c.Key] -eq $c.Expected) { Write-Detail "ssh -G $($c.Key) = $($eff[$c.Key])" }
            else { Write-Warn "ssh -G resolved $($c.Key)='$($eff[$c.Key])', expected '$($c.Expected)'"; $ConfigValid = $false }
        }
        if ($PrivKey) {
            $idf = $eff['identityfile']
            if ($idf -and ($idf.Trim('"') -replace '/', '\') -like "*$(Split-Path -Leaf $PrivKey)") { Write-Detail "ssh -G identityfile = $idf" }
            else { Write-Warn "ssh -G resolved identityfile='$idf', expected $PrivKey"; $ConfigValid = $false }
        }
    }
} else {
    Write-Detail 'ssh client not available - skipping ssh -G validation'
}

if ($ConfigValid) { Write-Ok "$ConfigPath validated" }
else {
    Write-Warn "config validation reported problems - restore with: Copy-Item '$ConfigBackup' '$ConfigPath'"
    $ConfigState += ' (validation warnings)'
}

# ===========================================================================
# Summary
# ===========================================================================

$elapsed = (Get-Date) - $Script:StartTime

Write-Section 'SUMMARY'
Write-Field 'Server'        "${Server}:${EffectivePort} (alias: $ServerAlias)"
Write-Field 'User'          $NewUser
Write-Field 'Keys'          "$($KeyFiles.Count) installed -> /home/$NewUser/.ssh/authorized_keys"
Write-Field 'Key login'     $(if ($NewPortOk) { "verified on port $EffectivePort" } elseif ($KeyLoginOk) { "verified on port $InitialPort only" } else { 'NOT verified' }) $(if ($NewPortOk -or $KeyLoginOk) { 'Green' } else { 'Yellow' })
Write-Field 'Docker script' $(if ($HaveDockerScript) { "/home/$NewUser/install-docker.sh" } else { 'not copied' })
Write-Field 'sshd'          $HardenState $(if ($NewPortOk) { 'Green' } elseif ($RolledBack) { 'Red' } else { 'Yellow' })
Write-Field 'Firewall'      $FirewallState
Write-Field 'fail2ban'      $Fail2banState
Write-Field 'Auto updates'  $UpdatesState
Write-Field 'Kernel'        $SysctlState
Write-Field 'Docker'        $DockerState
Write-Field 'ssh config'    $ConfigState $(if ($ConfigValid) { 'White' } else { 'Yellow' })
Write-Field 'Config backup' $ConfigBackup 'DarkGray'
Write-Field 'Warnings'      "$Script:WarnCount" $(if ($Script:WarnCount -gt 0) { 'Yellow' } else { 'Green' })
Write-Field 'Elapsed'       ('{0:mm\:ss}' -f $elapsed) 'DarkGray'
if ($Script:LogPath) { Write-Field 'Log' $Script:LogPath 'DarkGray' }
Write-Rule 'DarkCyan'

Write-Host ''
Write-Host '  NEXT STEPS' -ForegroundColor Cyan
Write-Host "    ssh $ServerAlias" -ForegroundColor White
if ($HaveDockerScript -and -not $InstallDocker) {
    Write-Host "    ssh $ServerAlias 'sudo ./install-docker.sh'" -ForegroundColor White -NoNewline
    Write-Host '   # installs Docker, adds you to the docker group' -ForegroundColor DarkGray
}
if ($RolledBack) {
    Write-Host ''
    Write-Err "sshd hardening was ROLLED BACK - the server is unchanged on port $InitialPort. Check the log and retry."
} elseif (-not $NewPortOk) {
    Write-Host ''
    Write-Warn 'key login on the final port was never confirmed - test it before you close your root session'
}
Write-Host ''
