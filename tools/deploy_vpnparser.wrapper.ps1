<#
.SYNOPSIS
Compatibility wrapper: delegate to the tracked deployment script.

.DESCRIPTION
The deployment script is TRACKED IN THE REPOSITORY at
`tools/deploy_vpnparser.ps1`, with its security-critical logic in
`tools/DeployVpnParser/DeployVpnParser.psm1`. This file is the thin shim for
the historical entry point: it keeps the caller-facing parameters and hands
them to the maintained script, and nothing else. It used to live only in the
workspace `outputs/` directory, i.e. outside the checkout, which meant every
guard in it was skipped by CI — a fresh clone has no `outputs/` sibling — and
its delegation target and PAT handling could not be tested at all.

Everything worth reading, reviewing or testing is in the repository. Running
this wrapper is exactly equivalent to running the tracked script directly; it
exists so an existing invocation path keeps working.

    $env:VPN_DEPLOY_PAT = '<token with repository+workflow scope>'
    .\tools\deploy_vpnparser.wrapper.ps1 -RepoUrl https://github.com/owner/repository.git

The PAT is deliberately NOT forwarded on the command line when the caller did
not supply one: the tracked script then reads VPN_DEPLOY_PAT from the
environment it inherits, so the token never appears in an argument vector that
other processes on the machine can read.
#>
[CmdletBinding()]
param(
    [string]$Pat,
    [string]$GitName = "Moonishe",
    [string]$GitEmail = "Moonishe@users.noreply.github.com",
    [string]$Project,
    [string]$RepoUrl = "https://github.com/Moonishe/vpnparser.git",
    [string]$GitExe = "git"
)

$ErrorActionPreference = 'Stop'

# $PSScriptRoot is not populated inside a param-block default under Windows
# PowerShell 5.1 (`powershell -File` leaves it empty), so the project default
# is resolved here instead of in the signature.
if ([string]::IsNullOrWhiteSpace($Project)) {
    $Project = Split-Path -Parent $PSScriptRoot
}

# Resolved from this script's own directory, not from -Project: the wrapper
# ships next to the script it delegates to, and the delegation target must not
# depend on where the caller thinks the project lives.
$maintained = Join-Path $PSScriptRoot 'deploy_vpnparser.ps1'
if (-not (Test-Path -LiteralPath $maintained -PathType Leaf)) {
    throw "maintained deployment script not found: $maintained"
}

# -Pat is only forwarded when the caller actually supplied it; otherwise the
# tracked script picks VPN_DEPLOY_PAT up from the environment it inherits.
$splat = @{
    Project = $Project
    RepoUrl = $RepoUrl
    GitName = $GitName
    GitEmail = $GitEmail
    GitExe  = $GitExe
}
if ($PSBoundParameters.ContainsKey('Pat')) {
    $splat['Pat'] = $Pat
}

& $maintained @splat
exit $LASTEXITCODE
