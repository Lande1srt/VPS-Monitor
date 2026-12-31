# Installs probe-agent as a Windows service, fetched from the hub that served
# this script -- the same relayed, signature-checked path the Linux installer
# uses, so a Windows node only has to reach the hub.
#
#   powershell -ExecutionPolicy Bypass -File install-agent.ps1 -Server https://hub.example.com -Token TOKEN
#   powershell -ExecutionPolicy Bypass -File install-agent.ps1 -Server https://hub.example.com -Register KEY
#   powershell -ExecutionPolicy Bypass -File install-agent.ps1 -Upgrade
#   powershell -ExecutionPolicy Bypass -File install-agent.ps1 -Uninstall
#
# One-line form, as the hub panel prints it:
#   powershell -NoProfile -ExecutionPolicy Bypass -Command "irm https://hub.example.com/install-agent.ps1 | iex" -Server URL -Token TOKEN
param(
    [string]$Server = "",
    [string]$Token = "",
    [string]$Register = "",
    [string]$Name = "",
    [string]$Iface = "",
    [string]$Interval = "",
    [switch]$Insecure,
    [switch]$Upgrade,
    [switch]$Uninstall
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version 2.0

# Everything lives under one directory, matching the hub's own layout: the
# binary at the top and the token beside it, one path to inspect and to remove.
$Svc = "probe-agent"
$Root = Join-Path $env:ProgramFiles "probe"
$Bin = Join-Path $Root "probe-agent.exe"
$EnvFile = Join-Path $Root "agent.env"

function Write-Usage {
    Write-Output @"
installs probe-agent from the hub that served this script.

  install-agent.ps1 -Server URL (-Token TOKEN | -Register KEY) [options]
  install-agent.ps1 -Upgrade [-Iface LIST] [-Interval SECONDS]
  install-agent.ps1 -Uninstall

  -Server <url>       Hub base URL, e.g. https://hub.example.com
  -Token <token>      Node token from the hub panel
  -Register <key>     Registration key from the panel; exchanges it for this
                      node's own token, which is what a batch install uses
  -Name <name>        Names the node -Register creates
  -Iface <list>       Count traffic on these interfaces alone. Kept on rerun.
  -Interval <secs>    Report interval, 1-3600. Kept on rerun.
  -Insecure           Plain HTTP to a hub with no TLS in front
  -Upgrade            Reinstall from this machine's own token and hub address
  -Uninstall          Remove the service, binary and token
"@
}

if ($Uninstall) {
    sc.exe stop $Svc 2>$null | Out-Null
    sc.exe delete $Svc 2>$null | Out-Null
    Remove-Item -Force $Bin, $EnvFile -ErrorAction SilentlyContinue
    $remaining = Get-ChildItem $Root -ErrorAction SilentlyContinue
    if (-not $remaining) { Remove-Item $Root -ErrorAction SilentlyContinue }
    Write-Output "$Svc uninstalled"
    exit 0
}

# A service install writes to Program Files and creates a service; both need
# elevation.
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($id)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error "run as Administrator"
    exit 1
}

# Reinstall from what this machine already holds: the token and hub address come
# from the env file, which only an install writes.
if ($Upgrade) {
    if ($Token -or $Register) { Write-Error "--Upgrade takes no -Token or -Register"; exit 2 }
    if (Test-Path $EnvFile) {
        foreach ($line in Get-Content $EnvFile) {
            if ($line -match '^PROBE_SERVER=(.*)$') { $Server = $Matches[1] }
            if ($line -match '^PROBE_TOKEN=(.*)$') { $Token = $Matches[1] }
        }
    }
    if (-not $Token -or -not $Server) {
        Write-Error "no agent is installed here: $EnvFile holds no token and hub address."
        exit 2
    }
}

if ($Server) {
    if (-not ($Token -or $Register)) { Write-Usage; exit 2 }
}

# The scheme in lowercase, as the checks below match it.
# ${scheme} — not $scheme, because PowerShell parses "$scheme://" as a
# drive-qualified variable ($scheme:), like $env:PATH, and throws ParseException
# since no "scheme:" drive exists. Braces delimit the name explicitly.
if ($Server -match '^(.*?)://(.*)$') {
    $scheme = $Matches[1].ToLower()
    $Server = "${scheme}://$($Matches[2])"
} else {
    $scheme = if ($Insecure) { "http" } else { "https" }
    $Server = "${scheme}://$Server"
}

# Same plaintext refusal as the Linux installer: the binary is fetched over this
# channel and runs with SYSTEM rights, so the token must not travel in the clear.
$hostPart = ($Server -replace '^.*?://', '') -replace '/.*$', ''
$hostPart = $hostPart -replace '@.*$', ''
$isLoopback = ($hostPart -eq 'localhost') -or ($hostPart -eq '::1') -or ($hostPart -match '^127\.\d+\.\d+\.\d+$')
if ($Server -like 'http://*' -and -not $isLoopback -and -not $Insecure) {
    Write-Error "refusing plaintext http:// to a remote hub; use https://, or -Insecure if it has no TLS"
    exit 2
}

# Windows on a VPS is x86_64; the hub relays that architecture.
$Arch = "x86_64-windows"

# Stop an agent already running here before replacing its binary.
sc.exe stop $Svc 2>$null | Out-Null

# The hub relays the binary and its signature, so the node need only reach the
# hub it already talks to -- the same reason the Linux installer fetches from
# /probe/{arch} and never from GitHub.
$url = "$($Server.TrimEnd('/'))/probe/$Arch"
$tmp = Join-Path $env:TEMP "probe-agent-download.exe"
Remove-Item -Force $tmp -ErrorAction SilentlyContinue

Write-Output "downloading $Svc ($Arch)"
$code = & curl.exe -sSL --max-time 300 -w "%{http_code}" -o $tmp $url
if ($LASTEXITCODE -ne 0) { Write-Error "download failed"; exit 1 }
if ($code -ne "200") {
    $head = (Get-Content $tmp -TotalCount 1 -ErrorAction SilentlyContinue)
    Write-Error "download failed (HTTP $code): $head"
    exit 1
}

# The hub verified the signature before relaying; what remains is to confirm the
# bytes are a Windows executable rather than a mirror's error page.
$magic = [System.IO.File]::ReadAllBytes($tmp)[0..1]
if (-not ($magic[0] -eq 0x4D -and $magic[1] -eq 0x5A)) {
    Write-Error "the download is not a Windows executable"
    exit 1
}

# Registration before the install is committed, mirroring the Linux order: the
# key is spent only after the binary is on disk and valid.
if (-not $Token) {
    Write-Output "registering $(if ($Name) { $Name } else { 'this machine' }) with the hub"
    $headers = @{ Authorization = "Bearer $Register" }
    if (Test-Path $EnvFile) {
        $held = (Get-Content $EnvFile | Where-Object { $_ -match '^PROBE_TOKEN=(.*)$' } | ForEach-Object { $Matches[1] } | Select-Object -Last 1)
        if ($held) { $headers["X-Node-Token"] = $held }
    }
    try {
        $resp = Invoke-WebRequest -Uri "$($Server.TrimEnd('/'))/api/agent/register" -Method Post -Headers $headers -Body $Name -ContentType "text/plain"
        $Token = $resp.Content.Trim()
    } catch {
        Write-Error "registration failed: $($_.Exception.Message)"
        exit 1
    }
    if (-not $Token) { Write-Error "the hub answered without a token"; exit 1 }
}

# Install the binary and write the env file before creating the service, so a
# service that exists always has a binary and a token behind it.
New-Item -ItemType Directory -Force -Path $Root | Out-Null
Copy-Item -Force $tmp $Bin
Remove-Item -Force $tmp -ErrorAction SilentlyContinue

$envContent = "PROBE_SERVER=$Server`r`nPROBE_TOKEN=$Token"
if ($Iface) { $envContent += "`r`nPROBE_IFACE=$Iface" }
Set-Content -Path $EnvFile -Value $envContent -Encoding Ascii

if (-not $Interval) { $Interval = "1" }
if ($Interval -notmatch '^\d+$' -or [int]$Interval -lt 1 -or [int]$Interval -gt 3600) {
    Write-Error "interval must be an integer from 1 to 3600"
    exit 2
}

# The service runs the binary with --service, which reads agent.env next to the
# executable; the interval and plaintext flag travel in the command line, as the
# Linux unit's ExecStart does.
#
# The quotes must wrap the exe path *and* its arguments: sc.exe's parser splits
# a bare `"path" args` value on whitespace and rejects the stray tokens with
# 1639 (invalid command line). One quoted string is what it accepts.
$svcArgs = "--service --interval $Interval"
if ($Insecure) { $svcArgs += " --insecure" }
$binPath = "`"$Bin $svcArgs`""

sc.exe delete $Svc 2>$null | Out-Null
sc.exe create $Svc binPath= $binPath start= auto | Out-Null
sc.exe description $Svc "probe agent" | Out-Null
# Restart on failure, the Windows counterpart of systemd's Restart=always.
sc.exe failure $Svc reset= 0 actions= restart/5000/restart/5000/restart/5000 | Out-Null
sc.exe start $Svc | Out-Null

Start-Sleep -Seconds 3
# sc.exe query returns an array of lines; `$status -notmatch` filters elements
# rather than testing the whole output, so any line without RUNNING (the
# SERVICE_NAME line, for one) made the check fail even on a running service.
$status = (sc.exe query $Svc) -join "`n"
if ($status -notmatch 'RUNNING') {
    Write-Error "$Svc did not start; see: sc.exe query $Svc"
    exit 1
}

Write-Output "$Svc installed; follow it with: Get-Content $Root\agent.log"
