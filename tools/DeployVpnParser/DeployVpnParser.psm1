<#
.SYNOPSIS
Security-critical helpers for the vpnparser deployment overlay.

.DESCRIPTION
This module holds every decision the deployment makes *before* anything is
staged, copied, committed or pushed: which URLs are accepted, which paths may
leave the machine, how the git subprocess is invoked, and how staged content is
scanned for secrets.

It exists as a module (rather than as functions inlined in the entry script) so
the guards are callable from tests. `tests/test_deploy_script.py` imports this
file and drives the real functions; the previous arrangement kept them in a
script that lived OUTSIDE the checkout, so every guard skipped in a fresh CI
clone, and the only way to reach them was to pipe AST text through
PowerShell's dynamic-code operator.

The git-facing functions take an optional scriptblock seam (`-GitRunner`,
`-StagedContentReader`) so a test can supply canned output instead of a git
binary. Production always uses the default, which calls `Invoke-GitChecked`.
#>

#: Absolute path of the git executable `Invoke-GitChecked` shells out to.
#: Set once via Set-GitExecutable so the call site count stays at one.
$script:GitExe = $null

function Get-GitExecutable {
    <#
    .SYNOPSIS
    Return the currently configured git executable (null before Set-GitExecutable).
    #>
    return $script:GitExe
}

function Set-GitExecutable {
    <#
    .SYNOPSIS
    Point Invoke-GitChecked at a git executable.
    #>
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyString()]
        [string]$Path
    )

    $script:GitExe = $Path
}

function Assert-GitHubRepoUrl {
    <#
    .SYNOPSIS
    Validate a deployment target URL and return its canonical form.
    .DESCRIPTION
    Fails CLOSED: anything that is not exactly `https://github.com/<owner>/<repo>`
    is rejected. A URL that is merely *probably* fine is the vector this guards
    -- an `insteadOf` rewrite, a non-default port, an embedded credential or a
    `@handle`-style host would otherwise send the PAT to a host of the
    caller's choosing.

    `$Value` is deliberately not `Mandatory`: PowerShell's own binding failure
    for an empty string is locale-dependent, which left the explicit
    whitespace/empty check below unreachable and its message untestable.
    #>
    param(
        [Parameter(Position = 0)]
        [AllowEmptyString()]
        [AllowNull()]
        [string]$Value = ''
    )

    if ([string]::IsNullOrWhiteSpace($Value) -or $Value -ne $Value.Trim()) {
        throw 'RepoUrl is required and must not contain surrounding whitespace.'
    }
    if ($Value -match '[\r\n\\]') {
        throw 'RepoUrl contains an unsupported control or path separator.'
    }
    if ($Value -match '^[A-Za-z][A-Za-z0-9+.-]*://[^/]*@') {
        throw 'RepoUrl must not contain embedded credentials.'
    }
    if ($Value.Contains('?') -or $Value.Contains('#')) {
        throw 'RepoUrl must not contain a query or fragment.'
    }

    $uri = $null
    if (-not [Uri]::TryCreate($Value, [UriKind]::Absolute, [ref]$uri) -or $null -eq $uri) {
        throw 'RepoUrl must be a valid absolute URL.'
    }
    if ($uri.Scheme -ne 'https') {
        throw 'RepoUrl must use https.'
    }
    if ($uri.Host -ne 'github.com') {
        throw 'RepoUrl host must be github.com.'
    }
    if ($uri.Port -ne 443) {
        throw 'RepoUrl must use the default HTTPS port.'
    }
    if (-not [string]::IsNullOrEmpty($uri.UserInfo)) {
        throw 'RepoUrl must not contain embedded credentials.'
    }
    if (-not [string]::IsNullOrEmpty($uri.Query) -or -not [string]::IsNullOrEmpty($uri.Fragment)) {
        throw 'RepoUrl must not contain a query or fragment.'
    }
    if ($uri.AbsolutePath -notmatch '^/[^/]+/[^/]+$') {
        throw 'RepoUrl must contain exactly an owner and repository path.'
    }

    $parts = $uri.AbsolutePath.Trim('/').Split('/')
    $owner = $parts[0]
    $repository = $parts[1]
    if ($repository.EndsWith('.git', [StringComparison]::OrdinalIgnoreCase)) {
        $repository = $repository.Substring(0, $repository.Length - 4)
    }
    if (
        $owner -notmatch '^[A-Za-z0-9_.-]+$' -or
        $repository -notmatch '^[A-Za-z0-9_.-]+$' -or
        $owner -in @('.', '..') -or
        $repository -in @('.', '..') -or
        [string]::IsNullOrWhiteSpace($repository)
    ) {
        throw 'RepoUrl owner or repository is not a supported GitHub path.'
    }
    return "https://github.com$($uri.AbsolutePath)"
}

function Resolve-GitExecutable {
    <#
    .SYNOPSIS
    Accept either a path to a git executable or a bare command name.
    #>
    param(
        [Parameter(Mandatory = $true)]
        [string]$Value
    )

    if (Test-Path -LiteralPath $Value -PathType Leaf) {
        return (Resolve-Path -LiteralPath $Value).Path
    }
    $command = Get-Command $Value -CommandType Application -ErrorAction SilentlyContinue
    if ($null -ne $command) {
        return @($command)[0].Source
    }
    throw "git executable not found: $Value"
}

function Resolve-PythonExecutable {
    <#
    .SYNOPSIS
    Locate a usable Python for the pre-commit quality gates.
    .DESCRIPTION
    Same fallback shape as Resolve-GitExecutable: the configured value first,
    then whatever is on PATH. `python` rather than `python3`, because the
    Windows launcher has no `python3` alias.
    #>
    param()

    foreach ($candidate in @('python', 'python3', 'py')) {
        $command = Get-Command $candidate -CommandType Application -ErrorAction SilentlyContinue
        if ($null -ne $command) {
            return @($command)[0].Source
        }
    }
    throw 'python executable not found on PATH; cannot run the pre-commit quality gates'
}

function Invoke-GitChecked {
    <#
    .SYNOPSIS
    Run git and fail closed on a non-zero exit code.
    .DESCRIPTION
    The ONLY place in the deployment that starts git. `$LASTEXITCODE` is read
    immediately after the invocation: PowerShell resets it on the next native
    command, and a `git` that fails must never look like success (which is how
    a failed clone used to be followed by a push into somebody else's repo).
    #>
    param(
        [Parameter(Mandatory = $true)]
        [string[]]$Arguments
    )

    $output = & $script:GitExe @Arguments
    $exitCode = $LASTEXITCODE
    if ($exitCode -ne 0) {
        $commandText = $Arguments -join ' '
        throw "git $commandText failed with exit code $exitCode"
    }
    return @($output)
}

function Get-DefaultGitRunner {
    <#
    .SYNOPSIS
    Return the production git runner: every call goes through Invoke-GitChecked.
    #>
    return {
        param([string[]]$GitArguments)
        return @(Invoke-GitChecked -Arguments $GitArguments)
    }
}

function Assert-IsolatedGitRemote {
    <#
    .SYNOPSIS
    Verify the clone's origin still points at the validated URL.
    .DESCRIPTION
    Runs against a clone made with an isolated HOME/global config, but a
    hostile or merely unexpected `url.*.insteadOf` rewrite in the *local*
    config would redirect the push. Both the read URL and the push URL are
    compared verbatim, and any rewriting rule aborts the deployment.
    #>
    param(
        [Parameter(Mandatory = $true)][string]$RepoPath,
        [Parameter(Mandatory = $true)][string]$CanonicalUrl,
        [scriptblock]$GitRunner
    )

    if ($null -eq $GitRunner) { $GitRunner = Get-DefaultGitRunner }

    $configured = @(& $GitRunner @('-C', $RepoPath, 'config', '--get', 'remote.origin.url'))
    if ($configured.Count -ne 1 -or $configured[0] -ne $CanonicalUrl) {
        throw 'Git remote.origin.url does not match the validated GitHub URL.'
    }
    $effective = @(& $GitRunner @('-C', $RepoPath, 'remote', 'get-url', 'origin'))
    if ($effective.Count -ne 1 -or $effective[0] -ne $CanonicalUrl) {
        throw 'Git URL rewriting changed the origin remote; refusing deployment.'
    }
    $effectivePush = @(& $GitRunner @('-C', $RepoPath, 'remote', 'get-url', '--push', 'origin'))
    if ($effectivePush.Count -ne 1 -or $effectivePush[0] -ne $CanonicalUrl) {
        throw 'Git URL rewriting changed the push remote; refusing deployment.'
    }
    $localConfig = @(& $GitRunner @('-C', $RepoPath, 'config', '--local', '--list', '--show-origin'))
    $rewrites = @($localConfig | Where-Object {
        $_ -match '(?i)url\..*\.(?:insteadof|pushinsteadof)'
    })
    if ($rewrites.Count -ne 0) {
        throw 'Git local configuration contains URL rewriting; refusing deployment.'
    }
}

function Assert-PushedBranch {
    <#
    .SYNOPSIS
    Verify the branch on the remote is the commit this run just pushed.
    .DESCRIPTION
    `git push` reporting success is not proof: a pre-push hook, a racing
    concurrent run or a rejected ref update all leave a different SHA on the
    remote while the local checkout looks fine. This reads the remote ref back.
    #>
    param(
        [Parameter(Mandatory = $true)][string]$RepoPath,
        [Parameter(Mandatory = $true)][string]$Branch,
        [scriptblock]$GitRunner
    )

    if ($null -eq $GitRunner) { $GitRunner = Get-DefaultGitRunner }

    $headLines = @(& $GitRunner @('-C', $RepoPath, 'rev-parse', 'HEAD'))
    if ($headLines.Count -ne 1 -or $headLines[0] -notmatch '^[0-9a-fA-F]{40}$') {
        throw 'Could not determine the local pushed commit.'
    }
    $head = ([string]$headLines[0]).Trim()
    $remoteLines = @(& $GitRunner @('-C', $RepoPath, 'ls-remote', '--heads', 'origin', $Branch))
    $remoteLines = @(
        $remoteLines |
            ForEach-Object { ([string]$_).Trim() } |
            Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) }
    )
    $remoteRef = "refs/heads/$Branch"
    $remoteResults = @($remoteLines | Where-Object {
        $_ -match ('^[0-9a-fA-F]{40}\s+' + [regex]::Escape($remoteRef) + '$')
    })
    if ($remoteLines.Count -ne 1 -or $remoteResults.Count -ne 1) {
        throw 'Git remote branch verification returned an unexpected result.'
    }
    $remoteSha = ([regex]::Match($remoteResults[0], '^[0-9a-fA-F]{40}')).Value
    if (-not [string]::Equals($remoteSha, $head, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Remote branch does not match the just-pushed local commit.'
    }
}

function Test-ForbiddenDeployPath {
    <#
    .SYNOPSIS
    Reject anything that must never leave the machine inside the overlay.
    .DESCRIPTION
    Fails CLOSED on the deny list: tests, generated build output, published
    output, runtime caches, every `.env` variant except the template, and
    binaries. An allow-list would be safer still, but this list is paired with
    the explicit `$copy` manifest, which is itself checked for completeness.
    #>
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    return (
        $Path -match '(^|/)__pycache__(/|$)|(^|/)(tests|build|output|data|coverage|\.pytest_cache|\.ruff_cache|\.mypy_cache|\.hypothesis)(/|$)' -or
        $Path -eq '.env' -or
        $Path -match '(^|/)\.env\.(?!example$)' -or
        $Path -match '(^|/)xray\.exe$'
    )
}

function Test-HighEntropyValue {
    <#
    .SYNOPSIS
    Decide whether a candidate string looks like a real secret.
    .DESCRIPTION
    Entropy alone flags documentation (`CHANGELOG.md` quotes, `os.environ[...]`
    lookups, `<your-token>` placeholders, base64 of repeated characters), so the
    obvious non-secrets are rejected first and only a value spanning at least
    two character classes with enough distinct characters survives.
    #>
    param(
        [Parameter(Mandatory = $true)]
        [string]$Value
    )

    if ($Value.Length -lt 20) {
        return $false
    }
    $normalized = $Value.Trim([char[]]@(34, 39, 96, 91, 93))
    if (
        $normalized -match '(?i)(example|placeholder|change[_-]?me|your[-_]|dummy|fake|redacted|not[-_ ]?a[-_ ]?(real|secret)|super[-_]?password|free[-_]?password|os\.environ|getenv|process\.env|unquote|quote|urlparse|self\.|cfg\.|config\.|settings\.|uuid_or_password|request|response|<[^>]+>|\$\{[^}]+\})' -or
        $normalized -match '^(.)\1{7,}$'
    ) {
        return $false
    }
    $characterClasses = 0
    if ($normalized -cmatch '[a-z]') { $characterClasses++ }
    if ($normalized -cmatch '[A-Z]') { $characterClasses++ }
    if ($normalized -match '\d') { $characterClasses++ }
    if ($normalized -match '[^A-Za-z0-9]') { $characterClasses++ }
    $uniqueCharacters = @($normalized.ToCharArray() | Sort-Object -Unique).Count
    return $characterClasses -ge 2 -and $uniqueCharacters -ge 8
}

function Get-SecretPatternClasses {
    <#
    .SYNOPSIS
    Return the high-confidence secret pattern classes present in a document.
    .DESCRIPTION
    Fails CLOSED for the two unambiguous markers (a private key block, an AWS
    access key id) and requires :func:`Test-HighEntropyValue` for the rest, so
    a prose mention of `password =` is not treated as a leak. Only the CLASS
    name is returned, never the matched value: a finding that quotes the secret
    would leak it into CI logs.
    #>
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyString()]
        [string]$Text
    )

    $patterns = [ordered]@{
        'private-key' = '-----BEGIN\s+(?:RSA\s+|EC\s+|DSA\s+|OPENSSH\s+|PGP\s+)?PRIVATE KEY-----'
        'github-token' = '\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{16,}\b'
        'github-fine-grained-token' = '\bgithub_pat_[A-Za-z0-9_]{16,}\b'
        'aws-access-key' = '\bAKIA[0-9A-Z]{16}\b'
        'bearer-value' = '(?i)\bAuthorization["''`]?\s*:\s*["''`]?Bearer\s+([A-Za-z0-9._~+/=-]{20,})'
        'assigned-secret' = '(?i)\b(?:api[_-]?key|apikey|access[_-]?token|auth[_-]?token|password|passwd|secret|client[_-]?secret|private[_-]?key)\b["''`]?\s*[:=]\s*["''`]?([A-Za-z0-9_+/=.\-!@#]{20,})'
    }
    $classes = @()
    foreach ($entry in $patterns.GetEnumerator()) {
        $matches = [regex]::Matches($Text, [string]$entry.Value)
        foreach ($match in $matches) {
            $candidate = if ($match.Groups.Count -gt 1) {
                $match.Groups[1].Value
            }
            else {
                $match.Value
            }
            $alwaysFlag = $entry.Key -in @('private-key', 'aws-access-key')
            if ($alwaysFlag -or (Test-HighEntropyValue -Value $candidate)) {
                $classes += [string]$entry.Key
                break
            }
        }
    }
    return @($classes | Select-Object -Unique)
}

function Get-StagedContentFromIndex {
    <#
    .SYNOPSIS
    Read a path's content out of the git index.
    .DESCRIPTION
    `git show :<path>` reads the *staged* blob, which is what the commit will
    contain. Reading the working tree instead would let a `.gitignore`d or
    unstaged-but-tracked file slip past the scan, so the index form is the only
    one used. `--diff-filter=ACMR` (a working-tree vs HEAD diff) is deliberately
    absent: it misses renames whose content is unchanged and additions that were
    already staged by an earlier command.
    #>
    param(
        [Parameter(Mandatory = $true)][string]$RepoPath,
        [Parameter(Mandatory = $true)][string]$Relative
    )

    return (Invoke-GitChecked -Arguments @('-C', $RepoPath, 'show', ":$Relative")) -join "`n"
}

function Get-StagedSecretFindings {
    <#
    .SYNOPSIS
    Scan the content about to be committed for secrets.
    .DESCRIPTION
    Delegates to :func:`Get-StagedContentFromIndex` so what is judged is exactly
    what the commit will contain. `-StagedContentReader` is the test seam:
    production omits it and gets the index reader.
    #>
    param(
        [Parameter(Mandatory = $true)][string]$RepoPath,
        [Parameter(Mandatory = $true)][string[]]$StagedPaths,
        [scriptblock]$StagedContentReader
    )

    if ($null -eq $StagedContentReader) {
        $StagedContentReader = {
            param([string]$Repo, [string]$Relative)
            return Get-StagedContentFromIndex -RepoPath $Repo -Relative $Relative
        }
    }

    $findings = @()
    foreach ($relative in $StagedPaths) {
        # -join, not [string]: git's output arrives as a string ARRAY (one
        # element per line) and casting it would yield "System.Object[]".
        $content = (@(& $StagedContentReader $RepoPath $relative) -join "`n")
        $classes = @(Get-SecretPatternClasses -Text $content)
        if ($classes.Count -ne 0) {
            $findings += "$relative [$($classes -join ', ')]"
        }
    }
    return @($findings)
}

function Assert-CopyManifest {
    <#
    .SYNOPSIS
    Validate the explicit overlay manifest before anything is staged.
    .DESCRIPTION
    Fails CLOSED on an entry that is blank, absolute, contains `..` or a
    backslash, is duplicated, or lands on a forbidden path, and on a count that
    disagrees with `$ExpectedCount`. The count guard exists because the list is
    hand-maintained: adding or dropping an entry without updating the count
    would otherwise deploy a tree nobody reviewed.
    #>
    param(
        [Parameter(Mandatory = $true)][string[]]$Copy,
        [Parameter(Mandatory = $true)][int]$ExpectedCount,
        [Parameter(Mandatory = $true)][string]$Project
    )

    if ($Copy.Count -ne $ExpectedCount) {
        throw "copy manifest has $($Copy.Count) entries, expected $ExpectedCount"
    }
    $manifest = @{}
    foreach ($rel in $Copy) {
        if ([string]::IsNullOrWhiteSpace($rel) -or $rel.Contains('\')) {
            throw "invalid copy manifest path: $rel"
        }
        if ([System.IO.Path]::IsPathRooted($rel) -or $rel.Split('/') -contains '..') {
            throw "unsafe copy manifest path: $rel"
        }
        if ($manifest.ContainsKey($rel)) {
            throw "duplicate copy manifest path: $rel"
        }
        if (Test-ForbiddenDeployPath -Path $rel) {
            throw "forbidden path in copy manifest: $rel"
        }
        $src = Join-Path $Project $rel
        if (-not (Test-Path -LiteralPath $src -PathType Leaf)) {
            throw "missing local file: $rel"
        }
        $manifest[$rel] = $true
    }
    return $manifest
}

function Get-MissingRuntimeFiles {
    <#
    .SYNOPSIS
    Return tracked runtime files the manifest does not ship.
    .DESCRIPTION
    A new module that is not in the manifest is a module that silently does not
    reach the repository, and CI only notices when an import fails at runtime.
    The same is true of a workflow: `.github/workflows/lock.yml` was missing from
    the manifest while `ci.yml` and `update.yml` were on it, so the one job that
    keeps `requirements-dev.lock` in step with `pyproject.toml` existed in the
    repository and nowhere else. The tool scripts under `tools/` are covered for
    the same reason: the proofs are the only executable documentation of the
    parse/aggregate/write plumbing, and they import each other by name.

    Covered: `src/**/*.py`, `.github/workflows/*.yml`, and every `.py`/`.ps1`/
    `.psm1` under `tools/`. A missing directory is not an error here — the guard
    reports what is absent from the manifest, not what is absent from the disk.
    #>
    param(
        [Parameter(Mandatory = $true)][string]$Project,
        [Parameter(Mandatory = $true)][System.Collections.IDictionary]$Manifest
    )

    $expected = @()
    $expected += @(
        Get-ChildItem -LiteralPath (Join-Path $Project 'src') -Recurse -File -Filter '*.py' -ErrorAction SilentlyContinue |
            ForEach-Object { $_.FullName.Substring($Project.Length + 1).Replace('\', '/') }
    )
    $expected += @(
        Get-ChildItem -LiteralPath (Join-Path $Project '.github/workflows') -File -Filter '*.yml' -ErrorAction SilentlyContinue |
            ForEach-Object { $_.FullName.Substring($Project.Length + 1).Replace('\', '/') }
    )
    $expected += @(
        Get-ChildItem -LiteralPath (Join-Path $Project 'tools') -Recurse -File -ErrorAction SilentlyContinue |
            Where-Object { $_.Extension -in @('.py', '.ps1', '.psm1') } |
            ForEach-Object { $_.FullName.Substring($Project.Length + 1).Replace('\', '/') }
    )
    return @($expected | Where-Object { -not $Manifest.Contains($_) } | Sort-Object -Unique)
}

function Set-BestEffortPrivateAcl {
    <#
    .SYNOPSIS
    Restrict a temp file or directory to the current user, best effort.
    .DESCRIPTION
    The PAT is written to a temp file that git reads through GIT_ASKPASS.
    This narrows the ACL where icacls is available and is a no-op elsewhere:
    failing to restrict it must not abort a deployment.
    #>
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [switch]$Directory
    )

    try {
        $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
        $icacls = Join-Path $env:SystemRoot 'System32\icacls.exe'
        if (-not (Test-Path -LiteralPath $icacls)) {
            return
        }
        $rights = if ($Directory.IsPresent) { '(OI)(CI)(F)' } else { '(F)' }
        & $icacls $Path '/inheritance:r' '/grant:r' ("{0}:{1}" -f $identity, $rights) 2>$null | Out-Null
        if ($LASTEXITCODE -ne 0) {
            Write-Verbose "Best-effort ACL restriction failed for $Path (exit $LASTEXITCODE)."
        }
    }
    catch {
        Write-Verbose "Best-effort ACL restriction failed for ${Path}: $($_.Exception.Message)"
    }
}

Export-ModuleMember -Function @(
    'Assert-CopyManifest',
    'Assert-GitHubRepoUrl',
    'Assert-IsolatedGitRemote',
    'Assert-PushedBranch',
    'Get-DefaultGitRunner',
    'Get-GitExecutable',
    'Get-MissingRuntimeFiles',
    'Get-SecretPatternClasses',
    'Get-StagedContentFromIndex',
    'Get-StagedSecretFindings',
    'Invoke-GitChecked',
    'Resolve-GitExecutable',
    'Resolve-PythonExecutable',
    'Set-BestEffortPrivateAcl',
    'Set-GitExecutable',
    'Test-ForbiddenDeployPath',
    'Test-HighEntropyValue'
)
