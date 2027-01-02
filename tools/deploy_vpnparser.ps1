<#
.SYNOPSIS
Overlay the local project onto a GitHub repository and push the result.

.DESCRIPTION
Fails closed at every step: the target URL is validated, the PAT is read from
the parent environment and cleared immediately, the clone is made with an
isolated git configuration, every copied file is hash-verified, the staged
content is scanned for secrets, and the pushed branch is read back from the
remote before the run is called done.

The security-critical decisions live in `tools/DeployVpnParser/DeployVpnParser.psm1`
so `tests/test_deploy_script.py` can exercise them. Keep this file to the
orchestration: parameters, wiring, and the fail-closed sequence.

Set VPN_DEPLOY_PAT in the parent environment (or pass -Pat), then run:

    .\tools\deploy_vpnparser.ps1 -RepoUrl https://github.com/owner/repository.git

The PAT needs repository and workflow scopes.
#>
param(
    [string]$Pat,
    [string]$GitName = "Moonishe",
    [string]$GitEmail = "Moonishe@users.noreply.github.com",
    [string]$Project = (Split-Path -Parent $PSScriptRoot),
    [string]$RepoUrl = "https://github.com/Moonishe/vpnparser.git",
    [string]$GitExe = "git"
)

$ErrorActionPreference = 'Stop'

Import-Module -Name (Join-Path $PSScriptRoot 'DeployVpnParser\DeployVpnParser.psm1') -Force -DisableNameChecking

# The explicit overlay manifest. Adding or removing an entry REQUIRES updating
# $expectedCopyCount below: the count check is what stops a hand-edited list
# from shipping a tree nobody reviewed.
$copy = @(
    '.env.example',
    '.github/dependabot.yml',
    '.github/singbox.sha256',
    '.github/workflows/ci.yml',
    '.github/workflows/lock.yml',
    '.github/workflows/update.yml',
    '.github/xray.sha256',
    '.gitignore',
    '.pre-commit-config.yaml',
    'AGENTS.md',
    'CHANGELOG.md',
    'CODEOWNERS',
    'IMPROVEMENTS.md',
    'LICENSE',
    'Makefile',
    'README.md',
    'SECURITY.md',
    'bin/LICENSE-wintun.txt',
    'bin/README.md',
    'bin/LICENSE',
    'config/settings.yaml',
    'config/sources.json',
    'config/rf/README.ru.md',
    'config/rf/published.json',
    'config/rf/settings.yaml',
    'config/rf/sources.json',
    'docs/OPERATIONS.md',
    'docs/history/FIXES_REPORT-2026-08-28.md',
    'pyproject.toml',
    'requirements-dev.lock',
    'src/__init__.py',
    'src/aggregator/__init__.py',
    'src/aggregator/clash.py',
    'src/aggregator/merger.py',
    'src/aggregator/output.py',
    'src/env.py',
    'src/main.py',
    'src/notify/__init__.py',
    'src/notify/html_limits.py',
    'src/notify/report.py',
    'src/notify/telegram.py',
    'src/parsers/__init__.py',
    'src/parsers/anytls.py',
    'src/parsers/base.py',
    'src/parsers/hysteria2.py',
    'src/parsers/llm_fallback.py',
    'src/parsers/shadowtls.py',
    'src/parsers/shadowsocks.py',
    'src/parsers/subscription.py',
    'src/parsers/trojan.py',
    'src/parsers/tuic.py',
    'src/parsers/vless.py',
    'src/parsers/vmess.py',
    'src/publisher/__init__.py',
    'src/publisher/github.py',
    'src/publisher/verify.py',
    'src/repo_info.py',
    'src/scheduler/__init__.py',
    'src/scheduler/context.py',
    'src/scheduler/health_history.py',
    'src/scheduler/publication_history.py',
    'src/scheduler/runner.py',
    'src/scheduler/settings.py',
    'src/scheduler/stages/__init__.py',
    'src/scheduler/stages/aggregate.py',
    'src/scheduler/stages/base.py',
    'src/scheduler/stages/fetch.py',
    'src/scheduler/stages/filter.py',
    'src/scheduler/stages/liveness.py',
    'src/scheduler/stages/liveness_pool.py',
    'src/scheduler/stages/liveness_stages.py',
    'src/scheduler/stages/parse.py',
    'src/scheduler/stages/quality.py',
    'src/scheduler/stages/write.py',
    'src/scheduler/stats_history.py',
    'src/sources/__init__.py',
    'src/sources/github.py',
    'src/sources/list_types.py',
    'src/sources/manager.py',
    'src/sources/source_options.py',
    'src/utils/__init__.py',
    'src/utils/http.py',
    'src/utils/net.py',
    'src/utils/paths.py',
    'src/utils/win_job.py',
    'src/validators/__init__.py',
    'src/validators/address_guard.py',
    'src/validators/country_filter.py',
    'src/validators/geoip.py',
    'src/validators/proxy_health.py',
    'src/validators/proxy_pool.py',
    'src/validators/ru_network.py',
    'src/validators/singbox_probe.py',
    'src/validators/tcp_check.py',
    'src/validators/tls_check.py',
    'src/validators/transfer_probe.py',
    'src/validators/xray_probe.py',
    'tools/DeployVpnParser/DeployVpnParser.psm1',
    'tools/_harness.py',
    'tools/chk_agg.py',
    'tools/chk_run.py',
    'tools/chk_tuic.py',
    'tools/chk_xray.py',
    'tools/deploy_vpnparser.ps1',
    'tools/deploy_vpnparser.wrapper.ps1',
    'tools/e2e_run.py'
)
$expectedCopyCount = 106

# Validate the target BEFORE the PAT is read: a URL that fails here must not
# have had the credential in scope at all.
$canonicalRepoUrl = Assert-GitHubRepoUrl -Value $RepoUrl
if (-not $PSBoundParameters.ContainsKey('Pat')) {
    $Pat = $env:VPN_DEPLOY_PAT
}
$patValue = $Pat
$Pat = $null
Remove-Item Env:VPN_DEPLOY_PAT -ErrorAction SilentlyContinue
if ([string]::IsNullOrWhiteSpace($patValue)) {
    throw 'PAT is required via -Pat or VPN_DEPLOY_PAT.'
}
Set-GitExecutable -Path (Resolve-GitExecutable -Value $GitExe)
if (-not (Test-Path -LiteralPath (Join-Path $Project 'pyproject.toml'))) {
    throw "project not found: $Project"
}
$Project = (Resolve-Path -LiteralPath $Project).Path
Invoke-GitChecked -Arguments @('--version') | Out-Null

$environment = @{}
$tempRoot = $null
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

try {
    $manifest = Assert-CopyManifest -Copy $copy -ExpectedCount $expectedCopyCount -Project $Project
    $missingRuntimeFiles = @(Get-MissingRuntimeFiles -Project $Project -Manifest $manifest)
    if ($missingRuntimeFiles.Count -ne 0) {
        throw "copy manifest misses current runtime files: $($missingRuntimeFiles -join ', ')"
    }

    $tempRoot = Join-Path $env:TEMP ('vpn-deploy-' + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $tempRoot -Force -ErrorAction Stop | Out-Null
    Set-BestEffortPrivateAcl -Path $tempRoot -Directory
    $repo = Join-Path $tempRoot 'clone'
    $gitHome = Join-Path $tempRoot 'git-home'
    $gitConfigHome = Join-Path $gitHome '.config'
    $globalGitConfig = Join-Path $tempRoot 'git-global.config'
    New-Item -ItemType Directory -Path $gitHome -Force -ErrorAction Stop | Out-Null
    New-Item -ItemType Directory -Path $gitConfigHome -Force -ErrorAction Stop | Out-Null
    [System.IO.File]::WriteAllText($globalGitConfig, '', $utf8NoBom)
    Set-BestEffortPrivateAcl -Path $gitHome -Directory
    Set-BestEffortPrivateAcl -Path $gitConfigHome -Directory
    Set-BestEffortPrivateAcl -Path $globalGitConfig
    $credentialFile = Join-Path $tempRoot 'git-pat.txt'
    $askpassScript = Join-Path $tempRoot 'git-askpass.ps1'
    $askpass = Join-Path $tempRoot 'git-askpass.cmd'

    $askpassScriptText = @'
param(
    [Parameter(Mandatory = $true)]
    [string]$Prompt
)
if ($Prompt -match '(?i)username') {
    [Console]::Out.Write('x-access-token')
    exit 0
}
$credentialPath = $env:VPN_DEPLOY_CREDENTIAL_FILE
if ([string]::IsNullOrWhiteSpace($credentialPath) -or -not (Test-Path -LiteralPath $credentialPath)) {
    exit 1
}
$value = [System.IO.File]::ReadAllText($credentialPath).Trim()
if ([string]::IsNullOrEmpty($value)) {
    exit 1
}
[Console]::Out.Write($value)
'@
    $askpassCommand = @'
@echo off
powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0git-askpass.ps1" %*
'@
    [System.IO.File]::WriteAllText($askpassScript, $askpassScriptText, $utf8NoBom)
    [System.IO.File]::WriteAllText($askpass, $askpassCommand, $utf8NoBom)
    [System.IO.File]::WriteAllText($credentialFile, '', $utf8NoBom)
    Set-BestEffortPrivateAcl -Path $askpassScript
    Set-BestEffortPrivateAcl -Path $askpass
    Set-BestEffortPrivateAcl -Path $credentialFile
    [System.IO.File]::WriteAllText($credentialFile, $patValue, $utf8NoBom)

    # Snapshot and neutralise every git/credential variable this run touches, so
    # an ambient GIT_SSL_NO_VERIFY or a pre-set GIT_CONFIG_COUNT cannot leak
    # into the clone. $env:GIT_SSL_NO_VERIFY is only ever REMOVED here, never set.
    foreach ($name in @(
        'GIT_ASKPASS',
        'GIT_ASKPASS_REQUIRE',
        'GIT_TERMINAL_PROMPT',
        'GIT_SSL_NO_VERIFY',
        'GIT_CONFIG_NOSYSTEM',
        'GIT_CONFIG_GLOBAL',
        'GIT_CONFIG_PARAMETERS',
        'GIT_CONFIG_COUNT',
        'GIT_CONFIG_KEY_0',
        'GIT_CONFIG_VALUE_0',
        'HOME',
        'USERPROFILE',
        'XDG_CONFIG_HOME',
        'VPN_DEPLOY_CREDENTIAL_FILE'
    )) {
        $environment[$name] = [Environment]::GetEnvironmentVariable($name, 'Process')
    }
    $env:GIT_ASKPASS = $askpass
    $env:GIT_ASKPASS_REQUIRE = 'force'
    $env:GIT_TERMINAL_PROMPT = '0'
    Remove-Item Env:GIT_SSL_NO_VERIFY -ErrorAction SilentlyContinue
    $env:GIT_CONFIG_NOSYSTEM = '1'
    $env:GIT_CONFIG_GLOBAL = $globalGitConfig
    $env:GIT_CONFIG_PARAMETERS = ''
    $env:GIT_CONFIG_COUNT = '1'
    $env:GIT_CONFIG_KEY_0 = 'credential.helper'
    $env:GIT_CONFIG_VALUE_0 = ''
    $env:HOME = $gitHome
    $env:USERPROFILE = $gitHome
    $env:XDG_CONFIG_HOME = $gitConfigHome
    $env:VPN_DEPLOY_CREDENTIAL_FILE = $credentialFile

    Invoke-GitChecked -Arguments @('clone', '--depth', '1', $canonicalRepoUrl, $repo) 2>$null | Out-Null
    Assert-IsolatedGitRemote -RepoPath $repo -CanonicalUrl $canonicalRepoUrl
    Invoke-GitChecked -Arguments @('-C', $repo, 'config', 'core.autocrlf', 'false')
    Invoke-GitChecked -Arguments @('-C', $repo, 'config', 'user.name', $GitName)
    Invoke-GitChecked -Arguments @('-C', $repo, 'config', 'user.email', $GitEmail)

    $legacyPaths = @('src/scheduler/stages/publish.py', 'tests/test_publish_stage.py')
    $destinationBefore = @{}
    foreach ($rel in $copy) {
        $dst = Join-Path $repo $rel
        if (Test-Path -LiteralPath $dst -PathType Leaf) {
            $destinationBefore[$rel] = (Get-FileHash -LiteralPath $dst -Algorithm SHA256).Hash
        }
    }
    $legacyTracked = @(Invoke-GitChecked -Arguments (@('-C', $repo, 'ls-files', '--') + $legacyPaths))

    $copied = 0
    $expectedStaged = @{}
    foreach ($rel in $copy) {
        $src = Join-Path $Project $rel
        $dst = Join-Path $repo $rel
        $dstDir = Split-Path $dst -Parent
        if (-not (Test-Path -LiteralPath $dstDir)) {
            New-Item -ItemType Directory -Force -Path $dstDir -ErrorAction Stop | Out-Null
        }
        Copy-Item -LiteralPath $src -Destination $dst -Force -ErrorAction Stop
        $sourceHash = (Get-FileHash -LiteralPath $src -Algorithm SHA256).Hash
        $destinationHash = (Get-FileHash -LiteralPath $dst -Algorithm SHA256).Hash
        if ($sourceHash -ne $destinationHash) {
            throw "copy content verification failed: $rel"
        }
        if (
            -not $destinationBefore.ContainsKey($rel) -or
            $destinationBefore[$rel] -ne $sourceHash
        ) {
            $expectedStaged[$rel] = $true
        }
        $copied++
    }
    if ($copied -ne $expectedCopyCount) {
        throw "copied $copied files, expected $expectedCopyCount"
    }
    foreach ($path in $legacyTracked) {
        $expectedStaged[[string]$path] = $true
    }

    Invoke-GitChecked -Arguments (@('-C', $repo, 'rm', '--ignore-unmatch', '-r', '--') + $legacyPaths) 2>$null | Out-Null
    Invoke-GitChecked -Arguments (@('-C', $repo, 'add', '--') + $copy)

    $tracked = @(Invoke-GitChecked -Arguments (@('-C', $repo, 'ls-files', '--') + $copy))
    $trackedSet = @{}
    foreach ($path in $tracked) {
        $trackedSet[[string]$path] = $true
    }
    $untrackedManifest = @($copy | Where-Object { -not $trackedSet.ContainsKey($_) })
    if ($untrackedManifest.Count -ne 0) {
        throw "destination is missing manifest files after staging: $($untrackedManifest -join ', ')"
    }

    $staged = @(Invoke-GitChecked -Arguments @('-C', $repo, 'diff', '--cached', '--name-only'))
    $stagedSet = @{}
    foreach ($path in $staged) {
        $stagedSet[[string]$path] = $true
    }
    $missingStaged = @($expectedStaged.Keys | Where-Object { -not $stagedSet.ContainsKey([string]$_) })
    $unexpectedStaged = @($staged | Where-Object { -not $expectedStaged.ContainsKey([string]$_) })
    if ($missingStaged.Count -ne 0) {
        throw "expected staged paths are missing: $($missingStaged -join ', ')"
    }
    if ($unexpectedStaged.Count -ne 0) {
        throw "unexpected paths staged: $($unexpectedStaged -join ', ')"
    }
    $stagedCount = $staged.Count
    if ($stagedCount -ne $expectedStaged.Count) {
        throw "staged path count $stagedCount does not match expected count $($expectedStaged.Count)"
    }
    $forbiddenStaged = @($staged | Where-Object {
        ([string]$_ -notin $legacyPaths) -and (Test-ForbiddenDeployPath -Path ([string]$_))
    })
    if ($forbiddenStaged.Count -ne 0) {
        throw "forbidden paths staged: $($forbiddenStaged -join ', ')"
    }

    $secretFindings = @(Get-StagedSecretFindings -RepoPath $repo -StagedPaths $copy)
    if ($secretFindings.Count -ne 0) {
        throw "secret scan failed for staged files: $($secretFindings -join '; ')"
    }

    # Quality gates before anything is committed. The pipeline enforces
    # load_settings_strict at startup, so a malformed config/settings.yaml
    # shipped to the default branch makes every scheduled run fail closed for
    # up to the cron interval. ci.yml catches this later, but the fix would
    # already be on main.
    $python = Resolve-PythonExecutable
    if ($staged.Count -eq 0) {
        Write-Host 'nothing staged: the deployed tree already matches the manifest.'
    } else {
        Push-Location $repo
        try {
            # Only lint what this manifest actually ships. `tests/` is
            # deliberately NOT in the copy manifest (Test-ForbiddenDeployPath
            # rejects it), so naming it unconditionally made every deployment
            # abort with "Cannot find file: tests".
            $lintTargets = @('src')
            foreach ($optional in @('tests', 'tools')) {
                if (Test-Path -LiteralPath $optional -PathType Container) {
                    $lintTargets += $optional
                }
                else {
                    Write-Host "note: $optional is not in the deploy manifest; skipping it in the quality gates"
                }
            }
            & $python -m ruff check --no-cache @lintTargets
            if ($LASTEXITCODE -ne 0) { throw 'ruff check failed in the destination clone' }
            & $python -m ruff format --check --no-cache @lintTargets
            if ($LASTEXITCODE -ne 0) { throw 'ruff format --check failed in the destination clone' }
            & $python -m mypy --no-incremental src
            if ($LASTEXITCODE -ne 0) { throw 'mypy failed in the destination clone' }
            # pytest's testpaths is tests/; run it only when tests/ is present.
            if (Test-Path -LiteralPath 'tests' -PathType Container) {
                & $python -m pytest -q -p no:cacheprovider
                if ($LASTEXITCODE -ne 0) { throw 'pytest failed in the destination clone' }
            }
            else {
                Write-Host 'note: no tests/ in the destination clone; CI runs them after this push'
            }
            & $python -c "import yaml; from src.scheduler.settings import validate_settings_paths; validate_settings_paths(yaml.safe_load(open('config/settings.yaml', encoding='utf-8-sig'))); print('settings schema OK')"
            if ($LASTEXITCODE -ne 0) { throw 'config/settings.yaml failed strict validation' }
        } finally {
            Pop-Location
        }
    }

    $status = @(Invoke-GitChecked -Arguments @('-C', $repo, 'status', '--short'))
    $untracked = @($status | Where-Object { $_ -match '^\?\?' })
    if ($untracked.Count -ne 0) {
        throw "unexpected untracked paths in destination: $($untracked -join ', ')"
    }
    $added = @($status | Where-Object { $_ -match '^A\s' }).Count
    $modified = @($status | Where-Object { $_ -match '^M\s' }).Count
    $deleted = @($status | Where-Object { $_ -match '^D\s' }).Count
    Write-Host "staged: A=$added M=$modified D=$deleted (manifest=$expectedCopyCount)"

    $msg = @(
        'Deploy vpnparser runtime overlay',
        '',
        '- synchronize the explicit runtime and workflow manifest',
        '- preserve checksum pins and package initializers'
    ) -join "`n"
    # Idempotent: an empty staged set means the tree already matches the
    # manifest. `git commit` would exit 1 with "nothing to commit" and abort
    # the script before the push, so a re-run of a successful deployment used
    # to fail with a confusing error.
    if ($staged.Count -eq 0) {
        Write-Host 'nothing to commit: destination already matches the manifest.'
    } else {
        Invoke-GitChecked -Arguments @('-C', $repo, 'commit', '-m', $msg)
    }
    # The commit audit below describes the commit THIS run produced. On a no-op
    # re-run there is none, and `$expectedStaged` is empty while `git show HEAD`
    # still lists the previous deployment's files - so the comparison reported
    # every path as unexpected and aborted before the push. That broke the
    # documented idempotency and made a second run of a successful deployment
    # fail. Only audit when a commit actually happened.
    if ($staged.Count -eq 0) {
        Write-Host 'no new commit: skipping the commit audit (nothing was committed this run).'
    }
    else {
        $commitPaths = @(Invoke-GitChecked -Arguments @('-C', $repo, 'show', '--format=', '--name-only', 'HEAD'))
        $commitPathSet = @{}
        foreach ($path in $commitPaths) {
            if (-not [string]::IsNullOrWhiteSpace([string]$path)) {
                $commitPathSet[[string]$path] = $true
            }
        }
        $missingCommit = @($expectedStaged.Keys | Where-Object { -not $commitPathSet.ContainsKey([string]$_) })
        $unexpectedCommit = @($commitPaths | Where-Object {
            -not [string]::IsNullOrWhiteSpace([string]$_) -and
            -not $expectedStaged.ContainsKey([string]$_)
        })
        if ($missingCommit.Count -ne 0) {
            throw "commit is missing expected paths: $($missingCommit -join ', ')"
        }
        if ($unexpectedCommit.Count -ne 0) {
            throw "commit contains unexpected paths: $($unexpectedCommit -join ', ')"
        }
        if ($commitPathSet.Count -ne $expectedStaged.Count) {
            throw "commit path count $($commitPathSet.Count) does not match expected count $($expectedStaged.Count)"
        }
        $forbiddenCommit = @($commitPaths | Where-Object {
            ([string]$_ -notin $legacyPaths) -and (Test-ForbiddenDeployPath -Path ([string]$_))
        })
        if ($forbiddenCommit.Count -ne 0) {
            throw "commit contains forbidden paths: $($forbiddenCommit -join ', ')"
        }
    }

    Assert-IsolatedGitRemote -RepoPath $repo -CanonicalUrl $canonicalRepoUrl
    Invoke-GitChecked -Arguments @('-C', $repo, 'push', 'origin', 'main') 2>$null | Out-Null
    Assert-PushedBranch -RepoPath $repo -Branch 'main'
    Invoke-GitChecked -Arguments @('-C', $repo, 'log', '-1', '--format=%H %s')
    Write-Host 'DEPLOY DONE. Next: dispatch update.yml (mode=full, skip_publish=true) as a dress rehearsal,'
    Write-Host 'then watch the first scheduled run against the stop-conditions in plan section D.'
}
finally {
    $patValue = $null
    foreach ($name in $environment.Keys) {
        $value = $environment[$name]
        if ($null -eq $value) {
            [Environment]::SetEnvironmentVariable($name, $null, 'Process')
        }
        else {
            [Environment]::SetEnvironmentVariable($name, $value, 'Process')
        }
    }
    if ($null -ne $tempRoot -and (Test-Path -LiteralPath $tempRoot)) {
        Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
