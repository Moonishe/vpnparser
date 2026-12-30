"""Guards for the deployment script that ships from this repository.

Every test here runs in a fresh clone. The script used to live at
``<repo>/../outputs/deploy_vpnparser.ps1`` — outside the checkout — so all of
these guards ``pytest.skip``ped in CI and the supply-chain checks (staged-secret
scan, git-config isolation, pushed-HEAD verification) protected nothing. The
script is now tracked at :data:`_ENTRY_SCRIPT`, its security-critical logic in
:data:`_LOGIC_MODULE`, and the machine-specific entry point is a thin wrapper
that delegates to it.

Two kinds of test live here:

* **behavioural** — the real PowerShell functions are called through a small
  harness (``_harness``) over a JSON spec. The git-facing ones take an injected
  runner/reader, or are pointed at a stand-in "git" (the running interpreter),
  so no repository, network or git binary is required. Nothing is executed via
  ``Invoke-Expression`` on AST text any more.
* **structural** — a handful of ordering and fail-closed invariants live in the
  orchestration and can only be read from the source. Those are pinned by
  position in the file (what must happen *before* what), which is exactly the
  property that matters for a fail-closed sequence.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

_ROOT = Path(__file__).resolve().parent.parent
_ENTRY_SCRIPT = _ROOT / "tools" / "deploy_vpnparser.ps1"
_LOGIC_MODULE = _ROOT / "tools" / "DeployVpnParser" / "DeployVpnParser.psm1"

#: The maintained script must be tracked: a guard that skips is a guard that
#: protects nothing, so the module-level existence check below is deliberate
#: rather than a skip.
assert _ENTRY_SCRIPT.is_file(), f"missing tracked deploy script: {_ENTRY_SCRIPT}"
assert _LOGIC_MODULE.is_file(), f"missing tracked deploy logic: {_LOGIC_MODULE}"


@pytest.fixture(scope="module")
def entry_text() -> str:
    return _ENTRY_SCRIPT.read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def module_text() -> str:
    return _LOGIC_MODULE.read_text(encoding="utf-8")


def _copy_manifest() -> list[str]:
    """Return the explicit overlay manifest declared by the entry script."""
    text = _ENTRY_SCRIPT.read_text(encoding="utf-8")
    match = re.search(
        r"\$copy = @\((.*?)\n\)\n\$expectedCopyCount",
        text,
        re.DOTALL,
    )
    assert match is not None, "deployment copy manifest is not parseable"
    return re.findall(r"'([^']+)'", match.group(1))


# ---------------------------------------------------------------------------
# PowerShell harness
# ---------------------------------------------------------------------------

#: Drives the real module functions. Each branch answers one operation from the
#: JSON spec in $env:VPNP_DEPLOY_SPEC and prints a single JSON object, so the
#: Python side asserts on values instead of on process success alone.
_HARNESS = r"""
$ErrorActionPreference = 'Stop'
Import-Module -Name $env:VPNP_DEPLOY_MODULE -Force -DisableNameChecking
$spec = Get-Content -LiteralPath $env:VPNP_DEPLOY_SPEC -Raw | ConvertFrom-Json
$result = $null

function New-ReplayRunner {
    param($Replies)
    $script:Replies = @($Replies)
    return {
        param([string[]]$GitArguments)
        $text = ($GitArguments -join ' ')
        foreach ($entry in $script:Replies) {
            if ($text -like ('*' + [string]$entry.match + '*')) {
                return @(@($entry.lines) | ForEach-Object { [string]$_ })
            }
        }
        throw "unexpected git call: $text"
    }
}

if ($spec.op -eq 'url') {
    try {
        $result = @{ ok = $true; value = (Assert-GitHubRepoUrl -Value ([string]$spec.value)) }
    }
    catch {
        $result = @{ ok = $false; error = $_.Exception.Message }
    }
}
elseif ($spec.op -eq 'forbidden') {
    $result = @{ value = (Test-ForbiddenDeployPath -Path ([string]$spec.path)) }
}
elseif ($spec.op -eq 'high_entropy') {
    $result = @{ value = (Test-HighEntropyValue -Value ([string]$spec.value)) }
}
elseif ($spec.op -eq 'classes') {
    $result = @{ value = @(Get-SecretPatternClasses -Text ([string]$spec.text)) }
}
elseif ($spec.op -eq 'git_ok') {
    Set-GitExecutable -Path ([string]$spec.executable)
    $result = @{ value = @(Invoke-GitChecked -Arguments @($spec.arguments)) }
}
elseif ($spec.op -eq 'git_fail') {
    Set-GitExecutable -Path ([string]$spec.executable)
    try {
        $unused = @(Invoke-GitChecked -Arguments @($spec.arguments))
        $result = @{ threw = $false; value = @($unused) }
    }
    catch {
        $result = @{ threw = $true; error = $_.Exception.Message }
    }
}
elseif ($spec.op -eq 'staged_default') {
    # No injected reader: the real index reader runs against a stand-in "git"
    # that records the argv it was handed, so the test can prove the scan reads
    # the INDEX (`show :path`) and not the working tree.
    Set-GitExecutable -Path ([string]$spec.executable)
    $findings = @(Get-StagedSecretFindings -RepoPath ([string]$spec.repo) -StagedPaths @($spec.paths))
    $result = @{
        findings = @($findings)
        argv = @([System.IO.File]::ReadAllLines([string]$spec.argv_record))
    }
}
elseif ($spec.op -eq 'staged_sample') {
    $text = [string]$spec.text
    $reader = { param([string]$Repo, [string]$Relative) return $text }
    $findings = @(Get-StagedSecretFindings -RepoPath 'fake' -StagedPaths @($spec.paths) -StagedContentReader $reader)
    $result = @{ findings = @($findings) }
}
elseif ($spec.op -eq 'staged_manifest') {
    $root = [string]$spec.root
    $findings = @()
    foreach ($relative in @($spec.paths)) {
        $text = [System.IO.File]::ReadAllText((Join-Path $root ([string]$relative)))
        $classes = @(Get-SecretPatternClasses -Text $text)
        if ($classes.Count -ne 0) {
            $findings += "$relative [$($classes -join ', ')]"
        }
    }
    $result = @{ findings = @($findings) }
}
elseif ($spec.op -eq 'isolated_remote') {
    $runner = New-ReplayRunner -Replies $spec.replies
    try {
        Assert-IsolatedGitRemote -RepoPath 'fake-repo' -CanonicalUrl ([string]$spec.canonical) -GitRunner $runner
        $result = @{ threw = $false }
    }
    catch {
        $result = @{ threw = $true; error = $_.Exception.Message }
    }
}
elseif ($spec.op -eq 'pushed_branch') {
    $runner = New-ReplayRunner -Replies $spec.replies
    try {
        Assert-PushedBranch -RepoPath 'fake-repo' -Branch ([string]$spec.branch) -GitRunner $runner
        $result = @{ threw = $false }
    }
    catch {
        $result = @{ threw = $true; error = $_.Exception.Message }
    }
}
elseif ($spec.op -eq 'manifest') {
    try {
        $manifest = Assert-CopyManifest -Copy @($spec.copy) -ExpectedCount ([int]$spec.expected) -Project ([string]$spec.project)
        $result = @{ threw = $false; count = $manifest.Count }
    }
    catch {
        $result = @{ threw = $true; error = $_.Exception.Message }
    }
}
elseif ($spec.op -eq 'missing_runtime') {
    $hash = @{}
    foreach ($relative in @($spec.copy)) { $hash[[string]$relative] = $true }
    $result = @{ value = @(Get-MissingRuntimeFiles -Project ([string]$spec.project) -Manifest $hash) }
}
else {
    throw "unknown harness op: $($spec.op)"
}

ConvertTo-Json -InputObject $result -Depth 6 -Compress
"""

#: Body of the stand-in "git". It records the argv it received, then prints
#: $env:VPNP_FAKE_GIT_STDOUT (or exits with $env:VPNP_FAKE_GIT_EXIT). Enough
#: surface to drive Invoke-GitChecked and the index reader without a git binary.
_FAKE_GIT = """\
import os
import pathlib
import sys

pathlib.Path(os.environ["VPNP_FAKE_GIT_ARGV"]).write_text(
    "\\n".join(sys.argv[1:]), encoding="utf-8"
)
sys.stdout.write(os.environ.get("VPNP_FAKE_GIT_STDOUT", ""))
sys.exit(int(os.environ.get("VPNP_FAKE_GIT_EXIT", "0")))
"""


def _fake_git(tmp_path: Path) -> str:
    """Install a stand-in git and return the path to invoke it by.

    ``Set-GitExecutable`` takes a single executable, so the stand-in needs a
    real shim rather than "interpreter + script": git-shaped arguments such as
    ``-C <repo> show :<path>`` would otherwise be parsed as interpreter options
    and fail before the stand-in ever ran.
    """
    script = tmp_path / "fake_git.py"
    script.write_text(_FAKE_GIT, encoding="utf-8")
    if os.name == "nt":
        shim = tmp_path / "fake-git.cmd"
        shim.write_text(
            f'@echo off\r\n"{sys.executable}" "%~dp0fake_git.py" %*\r\n',
            encoding="utf-8",
        )
    else:  # pragma: no cover - POSIX-only shim shape
        shim = tmp_path / "fake-git"
        shim.write_text(
            f'#!/bin/sh\nexec "{sys.executable}" "$(dirname "$0")/fake_git.py" "$@"\n',
            encoding="utf-8",
        )
        shim.chmod(0o755)
    return str(shim)


def _powershell() -> str:
    """Return a PowerShell executable, preferring the cross-platform pwsh."""
    executable = shutil.which("pwsh") or shutil.which("powershell")
    if executable is None:  # pragma: no cover - neither shell installed
        pytest.skip("PowerShell is required for the deployment guards")
    return executable


def _harness(tmp_path: Path, spec: dict[str, Any], **env: str) -> dict[str, Any]:
    """Run one harness operation and return its decoded JSON answer."""
    spec_path = tmp_path / "harness-spec.json"
    spec_path.write_text(json.dumps(spec), encoding="utf-8")
    environment = os.environ.copy()
    environment["VPNP_DEPLOY_MODULE"] = str(_LOGIC_MODULE)
    environment["VPNP_DEPLOY_SPEC"] = str(spec_path)
    environment.update(env)
    result = subprocess.run(
        [_powershell(), "-NoProfile", "-NonInteractive", "-Command", _HARNESS],
        capture_output=True,
        env=environment,
        text=True,
        check=False,
    )
    assert result.returncode == 0, f"harness {spec['op']} failed:\n{result.stderr}"
    payload = result.stdout.strip()
    assert payload, f"harness {spec['op']} produced no output:\n{result.stderr}"
    decoded: dict[str, Any] = json.loads(payload)
    return decoded


def _fake_git_env(
    tmp_path: Path, *, stdout: str = "", exit_code: int = 0
) -> dict[str, str]:
    return {
        "VPNP_FAKE_GIT_ARGV": str(tmp_path / "git-argv.txt"),
        "VPNP_FAKE_GIT_STDOUT": stdout,
        "VPNP_FAKE_GIT_EXIT": str(exit_code),
    }


# ---------------------------------------------------------------------------
# the script is tracked, and it parses
# ---------------------------------------------------------------------------


def test_deploy_script_and_logic_module_are_tracked_in_the_checkout() -> None:
    """The reason these guards used to skip: the script was not in the repo.

    A CI clone has no ``outputs/`` sibling, so every assertion below was dead
    code in CI. The fix is structural — the script is a tracked file, so it
    ships with the code it deploys and can be reviewed in a diff.
    """
    for path in (_ENTRY_SCRIPT, _LOGIC_MODULE):
        assert path.is_file(), f"{path} must be tracked inside the checkout"
        assert path.is_relative_to(_ROOT)


def test_deploy_script_parses_without_powershell_errors(tmp_path: Path) -> None:
    """A syntax error in the deploy script must fail here, not at push time."""
    spec = tmp_path / "parse-spec.json"
    spec.write_text(
        json.dumps({"files": [str(_ENTRY_SCRIPT), str(_LOGIC_MODULE)]}),
        encoding="utf-8",
    )
    command = (
        "$ErrorActionPreference = 'Stop';"
        "$spec = Get-Content -LiteralPath $env:VPNP_DEPLOY_SPEC -Raw | ConvertFrom-Json;"
        "$errors = @();"
        "foreach ($file in @($spec.files)) {"
        "  $tokens = $null; $parseErrors = $null;"
        "  [void][System.Management.Automation.Language.Parser]::ParseFile("
        "    $file, [ref]$tokens, [ref]$parseErrors);"
        "  $errors += @($parseErrors | ForEach-Object { $_.Message });"
        "}"
        "if ($errors.Count -ne 0) { throw ($errors -join '; ') }"
    )
    environment = os.environ.copy()
    environment["VPNP_DEPLOY_SPEC"] = str(spec)
    result = subprocess.run(
        [_powershell(), "-NoProfile", "-NonInteractive", "-Command", command],
        capture_output=True,
        env=environment,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr


def test_deploy_script_never_invokes_dynamic_code(
    entry_text: str, module_text: str
) -> None:
    """No ``Invoke-Expression``/``iex`` — the anti-pattern the old guard used.

    The scanner tests used to reconstruct the script's functions by piping AST
    text through ``Invoke-Expression``. Now the functions are a module that is
    imported, so there is no text-to-code boundary left to guard.
    """
    for name, text in (("entry script", entry_text), ("logic module", module_text)):
        for pattern in (r"\bInvoke-Expression\b", r"\biex\b", r"\bInvoke-Command\b"):
            assert not re.search(pattern, text), f"{name} uses {pattern}"


# ---------------------------------------------------------------------------
# the overlay manifest
# ---------------------------------------------------------------------------


def test_deploy_manifest_covers_runtime_and_excludes_local_artifacts(
    entry_text: str,
) -> None:
    manifest = _copy_manifest()
    assert manifest, "the overlay manifest is empty"
    assert len(set(manifest)) == len(manifest), "the manifest lists a path twice"
    shipped = set(manifest)
    for directory in ("src", ".github/workflows", "tools"):
        expected = {
            path.relative_to(_ROOT).as_posix()
            for path in (_ROOT / directory).rglob("*")
            if path.is_file()
            and _DEPLOYABLE_SUFFIXES.intersection(
                path.suffixes,
            )
        }
        assert expected, f"no files found under {directory}"
        assert expected <= shipped, (
            f"manifest misses {directory} files: {sorted(expected - shipped)}"
        )
    for required in (
        ".env.example",
        ".github/xray.sha256",
        ".github/singbox.sha256",
        # The job that keeps requirements-dev.lock in step with pyproject.toml
        # was in the repository and in no overlay: a deployment left the server
        # running a lock nobody could refresh.
        ".github/workflows/lock.yml",
        ".github/workflows/ci.yml",
        ".github/workflows/update.yml",
        "src/parsers/anytls.py",
        "src/parsers/shadowtls.py",
        "src/sources/list_types.py",
        "src/__init__.py",
        "src/aggregator/__init__.py",
        "src/notify/__init__.py",
        "src/parsers/__init__.py",
        "src/publisher/__init__.py",
        "src/scheduler/__init__.py",
        "src/scheduler/stages/__init__.py",
        "src/sources/__init__.py",
        "src/utils/__init__.py",
        "src/validators/__init__.py",
    ):
        assert required in manifest, f"manifest misses {required}"
    assert not any(
        path == ".env"
        or path.startswith(("tests/", "build/", "output/", "data/"))
        or "__pycache__" in path
        for path in manifest
    ), "a local artifact or secret is on the deploy manifest"
    # The tools ship with the shared harness they import: deploying the proofs
    # without it would leave every one of them dead on arrival
    # (ModuleNotFoundError: _harness), and the failure would only surface on the
    # server.
    for harness in ("tools/_harness.py", "tools/deploy_vpnparser.wrapper.ps1"):
        assert harness in manifest, f"manifest misses {harness}"


#: Suffixes the overlay is expected to cover under ``src/``, ``.github/workflows/``
#: and ``tools/``. A workflow, a proof and a module are all things the deployed
#: tree cannot do without; data, binaries and caches are exactly what it must not
#: carry.
_DEPLOYABLE_SUFFIXES = {".py", ".yml", ".yaml", ".ps1", ".psm1"}


def test_declared_manifest_count_matches_the_manifest(entry_text: str) -> None:
    """The hand-maintained count is the guard against an unreviewed tree change.

    ``$copy`` and ``$expectedCopyCount`` are edited by hand in the same file. If
    an entry is added or removed without touching the count, the deployment
    aborts at runtime; this test catches the same drift at review time.
    """
    declared = re.search(r"\$expectedCopyCount = (\d+)", entry_text)
    assert declared is not None, "the script does not declare $expectedCopyCount"
    manifest = _copy_manifest()
    assert int(declared.group(1)) == len(manifest), (
        f"script declares {declared.group(1)} but the manifest lists {len(manifest)}"
    )


@pytest.mark.parametrize(
    ("mutation", "error"),
    [
        (["../secrets.txt", "src/main.py"], "unsafe copy manifest path"),
        (["src\\main.py", "src/env.py"], "invalid copy manifest path"),
        (["src/main.py", "src/main.py"], "duplicate copy manifest path"),
        (["tests/test_main.py", "src/main.py"], "forbidden path in copy manifest"),
        ([".env", "src/main.py"], "forbidden path in copy manifest"),
        (["xray.exe", "src/main.py"], "forbidden path in copy manifest"),
        (["src/main.py"], "copy manifest has 1 entries, expected 2"),
    ],
)
def test_copy_manifest_validation_fails_closed(
    tmp_path: Path,
    mutation: list[str],
    error: str,
) -> None:
    """Every manifest defect must abort, not shrink the overlay silently."""
    result = _harness(
        tmp_path,
        {
            "op": "manifest",
            "copy": mutation,
            "expected": 2,
            "project": str(_ROOT),
        },
    )
    assert result["threw"] is True
    assert error in result["error"]


def test_copy_manifest_validation_accepts_the_shipped_manifest(tmp_path: Path) -> None:
    manifest = _copy_manifest()
    result = _harness(
        tmp_path,
        {
            "op": "manifest",
            "copy": manifest,
            "expected": len(manifest),
            "project": str(_ROOT),
        },
    )
    assert result["threw"] is False
    assert result["count"] == len(manifest)


def test_missing_runtime_files_are_reported(tmp_path: Path) -> None:
    """A new module, workflow or tool script outside the manifest is detectable.

    The guard used to look at ``src/**/*.py`` only, so a workflow added under
    ``.github/workflows/`` and a proof added under ``tools/`` were both outside
    what it could see: the deployed tree simply did not have them.
    """
    complete = _copy_manifest()
    assert (
        _harness(
            tmp_path,
            {
                "op": "missing_runtime",
                "copy": complete,
                "project": str(_ROOT),
            },
        )["value"]
        == []
    )

    for dropped, expected in (
        ("src/main.py", "src/main.py"),
        (".github/workflows/lock.yml", ".github/workflows/lock.yml"),
        ("tools/_harness.py", "tools/_harness.py"),
        (
            "tools/DeployVpnParser/DeployVpnParser.psm1",
            "tools/DeployVpnParser/DeployVpnParser.psm1",
        ),
    ):
        without = [path for path in complete if path != dropped]
        missing = _harness(
            tmp_path,
            {"op": "missing_runtime", "copy": without, "project": str(_ROOT)},
        )["value"]
        assert missing == [expected], (dropped, missing)


# ---------------------------------------------------------------------------
# target URL validation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("url", "canonical"),
    [
        (
            "https://github.com/owner/repository",
            "https://github.com/owner/repository",
        ),
        (
            "https://github.com/owner/repository.git",
            "https://github.com/owner/repository.git",
        ),
        # The host is normalised to lower case by System.Uri, so the canonical
        # form is what the remote comparison later checks against.
        ("https://GitHub.com/Owner/Repo", "https://github.com/Owner/Repo"),
    ],
)
def test_github_repo_url_is_canonicalised(
    tmp_path: Path,
    url: str,
    canonical: str,
) -> None:
    result = _harness(tmp_path, {"op": "url", "value": url})
    assert result["ok"] is True
    assert result["value"] == canonical


@pytest.mark.parametrize(
    ("url", "error"),
    [
        ("", "required and must not contain surrounding whitespace"),
        ("  https://github.com/o/r  ", "surrounding whitespace"),
        ("http://github.com/o/r", "must use https"),
        ("https://gitlab.com/o/r", "host must be github.com"),
        ("https://github.com:8443/o/r", "default HTTPS port"),
        ("https://user:pass@github.com/o/r", "embedded credentials"),
        ("https://github.com/o/r?x=1", "query or fragment"),
        ("https://github.com/o/r#frag", "query or fragment"),
        ("https://github.com/o", "exactly an owner and repository path"),
        ("https://github.com/o/r/extra", "exactly an owner and repository path"),
        ("https://github.com/..%2f..%2fetc/passwd", "not a supported GitHub path"),
        # System.Uri collapses `..` segments, so the traversal is rejected by
        # the owner/repository shape check before it can name an outside path.
        ("https://github.com/o/..", "exactly an owner and repository path"),
        ("C:\\Windows\\system32", "control or path separator"),
        ("https://github.com/o/r\nrefs/heads/main", "control or path separator"),
    ],
)
def test_github_repo_url_validation_fails_closed(
    tmp_path: Path,
    url: str,
    error: str,
) -> None:
    """A "probably fine" URL is how a PAT reaches the wrong host.

    Every malformed target must throw. The function is the first thing the
    script runs, before the PAT is read, so a rejection never happens with the
    credential in scope.
    """
    result = _harness(tmp_path, {"op": "url", "value": url})
    assert result["ok"] is False
    assert error in result["error"]


# ---------------------------------------------------------------------------
# git invocation
# ---------------------------------------------------------------------------


def test_only_invoke_git_checked_starts_git(module_text: str, entry_text: str) -> None:
    """One native git call site, and it checks the exit code.

    ``$LASTEXITCODE`` is read on the line after the invocation: a bare ``git``
    call whose failure is ignored is exactly how a failed clone used to be
    followed by a push.
    """
    assert module_text.count("& $script:GitExe") == 1, (
        "git must be started from Invoke-GitChecked only"
    )
    body = module_text.split("function Invoke-GitChecked", 1)[1].split("}", 1)[0]
    assert "$exitCode = $LASTEXITCODE" in body
    assert 'throw "git $commandText failed with exit code $exitCode"' in body
    # The orchestration never reaches for git itself.
    assert "& git" not in entry_text
    assert "Invoke-GitChecked" in entry_text


def test_invoke_git_checked_returns_output(tmp_path: Path) -> None:
    result = _harness(
        tmp_path,
        {"op": "git_ok", "executable": _fake_git(tmp_path), "arguments": ["status"]},
        **_fake_git_env(tmp_path, stdout="origin\nmain\n"),
    )
    assert result["value"] == ["origin", "main"]


def test_invoke_git_checked_throws_on_non_zero_exit(tmp_path: Path) -> None:
    result = _harness(
        tmp_path,
        {"op": "git_fail", "executable": _fake_git(tmp_path), "arguments": ["status"]},
        **_fake_git_env(tmp_path, exit_code=3),
    )
    assert result["threw"] is True
    assert "failed with exit code 3" in result["error"]


# ---------------------------------------------------------------------------
# git remote isolation and pushed-HEAD verification
# ---------------------------------------------------------------------------


def _remote_replies(canonical: str) -> list[dict[str, Any]]:
    return [
        {"match": "config --get remote.origin.url", "lines": [canonical]},
        {"match": "remote get-url origin", "lines": [canonical]},
        {"match": "remote get-url --push origin", "lines": [canonical]},
        {
            "match": "config --local --list",
            "lines": ["file:.git/config\tcore.bare=false"],
        },
    ]


def test_isolated_remote_accepts_a_matching_origin(tmp_path: Path) -> None:
    canonical = "https://github.com/owner/repository.git"
    result = _harness(
        tmp_path,
        {
            "op": "isolated_remote",
            "canonical": canonical,
            "replies": _remote_replies(canonical),
        },
    )
    assert result["threw"] is False


@pytest.mark.parametrize(
    ("break_reply", "error"),
    [
        (
            {
                "match": "config --get remote.origin.url",
                "lines": ["https://evil.test/o/r.git"],
            },
            "does not match the validated GitHub URL",
        ),
        (
            {"match": "remote get-url origin", "lines": ["https://evil.test/o/r.git"]},
            "URL rewriting changed the origin remote",
        ),
        (
            {
                "match": "remote get-url --push origin",
                "lines": ["https://evil.test/o/r.git"],
            },
            "URL rewriting changed the push remote",
        ),
        (
            {
                "match": "config --local --list",
                "lines": [
                    "file:.git/config\turl.https://evil.test/.insteadof=https://github.com/"
                ],
            },
            "local configuration contains URL rewriting",
        ),
        (
            {"match": "config --get remote.origin.url", "lines": []},
            "does not match the validated GitHub URL",
        ),
    ],
)
def test_isolated_remote_fails_closed(
    tmp_path: Path,
    break_reply: dict[str, Any],
    error: str,
) -> None:
    """A rewritten origin or push URL must abort the deployment."""
    canonical = "https://github.com/owner/repository.git"
    replies = [
        break_reply if reply["match"] == break_reply["match"] else reply
        for reply in _remote_replies(canonical)
    ]
    result = _harness(
        tmp_path,
        {"op": "isolated_remote", "canonical": canonical, "replies": replies},
    )
    assert result["threw"] is True
    assert error in result["error"]


_HEAD = "0123456789abcdef0123456789abcdef01234567"
_OTHER = "fedcba9876543210fedcba9876543210fedcba98"


def test_pushed_branch_accepts_a_matching_head(tmp_path: Path) -> None:
    result = _harness(
        tmp_path,
        {
            "op": "pushed_branch",
            "branch": "main",
            "replies": [
                {"match": "rev-parse HEAD", "lines": [_HEAD]},
                {"match": "ls-remote", "lines": [f"{_HEAD}\trefs/heads/main"]},
            ],
        },
    )
    assert result["threw"] is False


@pytest.mark.parametrize(
    ("replies", "error"),
    [
        (
            [
                {"match": "rev-parse HEAD", "lines": [_HEAD]},
                {"match": "ls-remote", "lines": [f"{_OTHER}\trefs/heads/main"]},
            ],
            "Remote branch does not match the just-pushed local commit",
        ),
        (
            [
                {"match": "rev-parse HEAD", "lines": ["not-a-sha"]},
                {"match": "ls-remote", "lines": [f"{_HEAD}\trefs/heads/main"]},
            ],
            "Could not determine the local pushed commit",
        ),
        (
            [
                {"match": "rev-parse HEAD", "lines": [_HEAD]},
                {"match": "ls-remote", "lines": []},
            ],
            "unexpected result",
        ),
        (
            [
                {"match": "rev-parse HEAD", "lines": [_HEAD]},
                {
                    "match": "ls-remote",
                    "lines": [f"{_HEAD}\trefs/heads/main", f"{_OTHER}\trefs/heads/dev"],
                },
            ],
            "unexpected result",
        ),
    ],
)
def test_pushed_branch_fails_closed(
    tmp_path: Path,
    replies: list[dict[str, Any]],
    error: str,
) -> None:
    """``git push`` printing success is not proof the remote moved."""
    result = _harness(
        tmp_path,
        {"op": "pushed_branch", "branch": "main", "replies": replies},
    )
    assert result["threw"] is True
    assert error in result["error"]


# ---------------------------------------------------------------------------
# staged secret scanning
# ---------------------------------------------------------------------------

_SECRET_SAMPLE = (
    "-----BEGIN PRIVATE KEY-----\n"
    "ghp_1234567890abcdefghijklmnopqrstuv\n"
    "gho_1234567890abcdefghijklmnopqrstuv\n"
    "ghu_1234567890abcdefghijklmnopqrstuv\n"
    "ghs_1234567890abcdefghijklmnopqrstuv\n"
    "ghr_1234567890abcdefghijklmnopqrstuv\n"
    "github_pat_1234567890abcdefghijklmnopqrstuv\n"
    "AKIA1234567890ABCDEF\n"
    "Authorization: Bearer AbCdEf0123456789-xyzABC\n"
    "api_key=Zx9!Qwerty0123456789\n"
)
_ALL_CLASSES = [
    "private-key",
    "github-token",
    "github-fine-grained-token",
    "aws-access-key",
    "bearer-value",
    "assigned-secret",
]


def test_staged_secret_scanner_detects_every_pattern_class(tmp_path: Path) -> None:
    result = _harness(
        tmp_path,
        {
            "op": "staged_sample",
            "paths": ["staged.txt"],
            "text": _SECRET_SAMPLE,
        },
    )
    findings = result["findings"]
    assert len(findings) == 1, findings
    for expected in _ALL_CLASSES:
        assert expected in findings[0], f"scanner missed pattern class: {expected}"
    # A finding that quotes the secret would leak it into the CI log.
    for secret_line in _SECRET_SAMPLE.splitlines():
        if secret_line:
            assert secret_line not in findings[0]


def test_staged_secret_scanner_reads_the_index_not_the_working_tree(
    tmp_path: Path,
) -> None:
    """The scan must judge what the commit will contain.

    Driven end to end through the production index reader against a stand-in
    git, so the argv proves ``show :<path>`` is used and no working-tree diff
    filter stands in for it.
    """
    result = _harness(
        tmp_path,
        {
            "op": "staged_default",
            "executable": _fake_git(tmp_path),
            "repo": "fake-repo",
            "paths": ["src/main.py"],
            "argv_record": str(tmp_path / "git-argv.txt"),
        },
        **_fake_git_env(tmp_path, stdout=_SECRET_SAMPLE),
    )
    assert result["argv"] == ["-C", "fake-repo", "show", ":src/main.py"]
    assert len(result["findings"]) == 1
    for expected in _ALL_CLASSES:
        assert expected in result["findings"][0]


def test_staged_secret_scanner_accepts_the_clean_deploy_manifest(
    tmp_path: Path,
) -> None:
    """Every file the overlay ships must be secret-free.

    This is the check that makes the manifest itself worth reviewing: adding a
    file that quotes a real-looking token fails here.
    """
    result = _harness(
        tmp_path,
        {
            "op": "staged_manifest",
            "root": str(_ROOT),
            "paths": _copy_manifest(),
        },
    )
    assert result["findings"] == [], (
        f"the deploy manifest carries secret-like content: {result['findings']}"
    )


@pytest.mark.parametrize(
    ("value", "high_entropy"),
    [
        ("short", False),
        ("aaaaaaaaaaaaaaaaaaaaaaaa", False),
        ("os.environ", False),
        ("<your-token-here>", False),
        ("${SECRET_TOKEN}", False),
        ("uuid_or_password", False),
        ("self.api_key", False),
        ("Zx9!Qwerty0123456789", True),
        ("AbCdEf0123456789-xyzABC", True),
    ],
)
def test_high_entropy_filter_rejects_documentation_and_accepts_secrets(
    tmp_path: Path,
    value: str,
    high_entropy: bool,
) -> None:
    """Entropy alone flags prose; the allow-list of obvious non-secrets runs first."""
    result = _harness(tmp_path, {"op": "high_entropy", "value": value})
    assert result["value"] is high_entropy


def test_bearer_and_assigned_secret_classes_need_high_entropy(
    tmp_path: Path,
) -> None:
    """A placeholder in documentation must not read as a leak."""
    benign = (
        'password = "your_password_here"\n'
        "api_key = os.environ['LLM_API_KEY']\n"
        "Authorization: Bearer ${GITHUB_TOKEN}\n"
    )
    result = _harness(tmp_path, {"op": "classes", "text": benign})
    assert result["value"] == []

    leaky = "api_key=Zx9!Qwerty0123456789\n"
    assert _harness(tmp_path, {"op": "classes", "text": leaky})["value"] == [
        "assigned-secret",
    ]


# ---------------------------------------------------------------------------
# paths that must never leave the machine
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "path",
    [
        ".env",
        ".env.local",
        ".env.bak",
        "tests/test_main.py",
        "build/lib/src/main.py",
        "output/subscription.txt",
        "data/GeoLite2-Country.mmdb",
        "src/__pycache__/main.cpython-312.pyc",
        ".pytest_cache/CACHEDIR.TAG",
        "bin/xray.exe",
    ],
)
def test_forbidden_paths_are_rejected(tmp_path: Path, path: str) -> None:
    result = _harness(tmp_path, {"op": "forbidden", "path": path})
    assert result["value"] is True, f"{path} must not leave the machine"


@pytest.mark.parametrize(
    "path",
    [
        ".env.example",
        "src/main.py",
        "tools/deploy_vpnparser.ps1",
        "tools/DeployVpnParser/DeployVpnParser.psm1",
        "docs/OPERATIONS.md",
    ],
)
def test_allowed_paths_pass_the_forbidden_path_check(tmp_path: Path, path: str) -> None:
    result = _harness(tmp_path, {"op": "forbidden", "path": path})
    assert result["value"] is False, f"{path} is a legitimate deploy target"


# ---------------------------------------------------------------------------
# structural: the fail-closed ordering in the orchestration
# ---------------------------------------------------------------------------


def test_entry_script_fails_closed_on_the_first_line(entry_text: str) -> None:
    assert "$ErrorActionPreference = 'Stop'" in entry_text
    assert "DEPLOY DONE" in entry_text
    # A tampered copy must be detected between the source and the destination.
    assert (
        "Copy-Item -LiteralPath $src -Destination $dst -Force -ErrorAction Stop"
        in entry_text
    )
    assert "Get-FileHash -LiteralPath $src -Algorithm SHA256" in entry_text
    assert "Get-FileHash -LiteralPath $dst -Algorithm SHA256" in entry_text
    assert "copy content verification failed" in entry_text
    assert "destination is missing manifest files after staging" in entry_text
    assert "secret scan failed for staged files" in entry_text


def test_target_url_is_validated_before_the_pat_is_read(entry_text: str) -> None:
    """A rejected URL must never have had the credential in scope."""
    validate = entry_text.index("Assert-GitHubRepoUrl -Value $RepoUrl")
    assert validate < entry_text.index("$env:VPN_DEPLOY_PAT")
    assert validate < entry_text.index("$patValue = $Pat")
    # The PAT is copied out of the parameter and the environment variable is
    # dropped immediately, so a later `throw` cannot echo it back.
    assert entry_text.index("$patValue = $Pat") < entry_text.index(
        "Remove-Item Env:VPN_DEPLOY_PAT"
    )
    assert entry_text.index("Remove-Item Env:VPN_DEPLOY_PAT") < entry_text.index(
        "git-askpass.ps1"
    )


def test_git_config_isolation_precedes_the_clone(entry_text: str) -> None:
    """An ambient git config must not be able to redirect the push."""
    assert "$env:GIT_CONFIG_NOSYSTEM = '1'" in entry_text
    assert "$env:GIT_CONFIG_GLOBAL = $globalGitConfig" in entry_text
    assert "$env:GIT_CONFIG_PARAMETERS = ''" in entry_text
    assert "$env:HOME = $gitHome" in entry_text
    assert "$env:USERPROFILE = $gitHome" in entry_text
    assert "git-global.config" in entry_text
    assert (
        "[System.IO.File]::WriteAllText($globalGitConfig, '', $utf8NoBom)" in entry_text
    )
    clone = entry_text.index("'clone', '--depth'")
    assert entry_text.index("$env:GIT_CONFIG_NOSYSTEM = '1'") < clone
    assert entry_text.index("$env:GIT_CONFIG_GLOBAL = $globalGitConfig") < clone
    assert entry_text.index("Remove-Item Env:GIT_SSL_NO_VERIFY") < clone
    # TLS verification is only ever disabled by REMOVING an ambient override.
    assert "'GIT_SSL_NO_VERIFY'" in entry_text
    assert "$env:GIT_SSL_NO_VERIFY =" not in entry_text


def test_remote_isolation_is_asserted_before_the_push(entry_text: str) -> None:
    push = entry_text.index("'push', 'origin', 'main'")
    assert entry_text.count("Assert-IsolatedGitRemote -RepoPath $repo") >= 2
    assert entry_text.index("Assert-IsolatedGitRemote -RepoPath $repo") < push
    # A push that reports success is not proof; read the remote ref back.
    assert push < entry_text.index("Assert-PushedBranch -RepoPath $repo")
    assert "-Branch 'main'" in entry_text


def test_secret_scan_precedes_the_commit(entry_text: str) -> None:
    scan = entry_text.index("Get-StagedSecretFindings -RepoPath $repo")
    assert scan < entry_text.index("'commit', '-m'")


def test_quality_gates_run_in_the_destination_clone(entry_text: str) -> None:
    """A broken tree must not reach the default branch and wait for CI.

    The publish workflow enforces ``load_settings_strict`` at startup, so a
    malformed shipped ``config/settings.yaml`` would make every scheduled run
    fail closed for up to a cron interval.
    """
    for gate in (
        "ruff check --no-cache",
        "ruff format --check --no-cache",
        "mypy --no-incremental src",
        "pytest -q -p no:cacheprovider",
        "validate_settings_paths",
    ):
        assert gate in entry_text, (
            f"quality gate missing from the deploy script: {gate}"
        )


# ---------------------------------------------------------------------------
# the compatibility wrapper
# ---------------------------------------------------------------------------

#: The wrapper is TRACKED, so the guard that used to be allowed to skip (it
#: read the machine-local ``<repo>/../outputs/deploy_vpnparser.ps1``, which a
#: fresh CI clone does not have) is a normal test again. The tracked file lives
#: next to the script it delegates to, and its delegation target is resolved
#: from the script's own directory — so the whole contract is exercisable in a
#: temp directory with a stand-in for the maintained script, on any machine.
_WRAPPER = _ROOT / "tools" / "deploy_vpnparser.wrapper.ps1"

#: Stand-in for the maintained script. It reproduces the tracked script's own
#: PAT resolution — bound parameter, else VPN_DEPLOY_PAT from the inherited
#: environment — and reports only WHETHER a token was found and where it came
#: from. The value itself is never written down: a proof that records the
#: credential it was handed would leak it into the CI log.
_STUB_SCRIPT = r"""
[CmdletBinding()]
param(
    [string]$Pat,
    [string]$Project,
    [string]$RepoUrl,
    [string]$GitName,
    [string]$GitEmail,
    [string]$GitExe
)
$ErrorActionPreference = 'Stop'
$bound = $PSBoundParameters.ContainsKey('Pat')
if ($bound) {
    $source = 'parameter'
    $resolved = -not [string]::IsNullOrWhiteSpace($Pat)
}
else {
    $source = 'environment'
    $resolved = -not [string]::IsNullOrWhiteSpace($env:VPN_DEPLOY_PAT)
}
[System.IO.File]::WriteAllText(
    $env:VPNP_DEPLOY_REPORT,
    (ConvertTo-Json -InputObject @{
        bound = $bound
        source = $source
        resolved = $resolved
        repo = $RepoUrl
        project = $Project
        git_exe = $GitExe
        forwarded = @($PSBoundParameters.Keys | Sort-Object)
    } -Compress)
)
exit 0
"""


def _wrapper_env(tmp_path: Path) -> tuple[Path, Path]:
    """Lay a wrapper + stand-in pair in a temp dir; return (dir, report path).

    The pair is copied rather than symlinked: the test asserts on the real
    source text, and a temp copy is what proves the delegation target is
    resolved from the script's own directory instead of from the checkout it
    happens to sit in.
    """
    workspace = tmp_path / "tools"
    workspace.mkdir(parents=True, exist_ok=True)
    (workspace / _WRAPPER.name).write_text(
        _WRAPPER.read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    (workspace / "deploy_vpnparser.ps1").write_text(_STUB_SCRIPT, encoding="utf-8")
    report = tmp_path / "wrapper-report.json"
    return workspace, report


def _run_wrapper(
    tmp_path: Path,
    *args: str,
    pat_in_environment: str = "",
) -> dict[str, Any]:
    """Run the wrapper against the stand-in and return its decoded report."""
    workspace, report = _wrapper_env(tmp_path)
    environment = os.environ.copy()
    environment["VPNP_DEPLOY_REPORT"] = str(report)
    environment.pop("VPN_DEPLOY_PAT", None)
    if pat_in_environment:
        environment["VPN_DEPLOY_PAT"] = pat_in_environment
    result = subprocess.run(
        [
            _powershell(),
            "-NoProfile",
            "-NonInteractive",
            "-File",
            str(workspace / _WRAPPER.name),
            *args,
        ],
        capture_output=True,
        env=environment,
        text=True,
        check=False,
    )
    assert result.returncode == 0, (
        f"wrapper exited {result.returncode}:\n{result.stdout}\n{result.stderr}"
    )
    assert report.is_file(), f"the wrapper did not delegate at all:\n{result.stderr}"
    decoded: dict[str, Any] = json.loads(report.read_text(encoding="utf-8"))
    return decoded


def test_wrapper_is_tracked_and_delegates_to_the_maintained_script() -> None:
    """The legacy entry point is a file in the checkout, not a local habit.

    The wrapper used to exist only at ``<repo>/../outputs/``, so a CI clone had
    nothing to check and the test guarding it was allowed to skip — the one
    skip left in this file. Tracking it is what makes the rest of this section
    runnable.
    """
    assert _WRAPPER.is_file(), f"missing tracked deploy wrapper: {_WRAPPER}"
    assert _WRAPPER.is_relative_to(_ROOT)
    assert _WRAPPER.parent == _ENTRY_SCRIPT.parent, (
        "the wrapper must ship next to the script it delegates to, so it can "
        "resolve the delegation target from its own directory"
    )


def test_wrapper_delegates_and_forwards_the_non_credential_parameters(
    tmp_path: Path,
) -> None:
    """What the caller passed has to arrive, or the shim silently changes the run."""
    report = _run_wrapper(
        tmp_path,
        "-RepoUrl",
        "https://github.com/owner/repository.git",
        "-GitName",
        "Deploy Bot",
        "-GitExe",
        "/opt/git",
    )
    assert report["repo"] == "https://github.com/owner/repository.git"
    assert report["git_exe"] == "/opt/git"
    assert {"RepoUrl", "GitName", "GitEmail", "Project", "GitExe"} <= set(
        report["forwarded"],
    )
    # -Project defaults to the parent of the directory the wrapper ships in —
    # the checkout root in a real deployment, and the temp dir here. It is
    # derived from $PSScriptRoot, not hardcoded to a machine path.
    workspace, _ = _wrapper_env(tmp_path)
    assert Path(report["project"]) == workspace.parent


def test_wrapper_project_can_be_overridden(tmp_path: Path) -> None:
    """A caller pointing the shim at another checkout must be honoured."""
    report = _run_wrapper(tmp_path, "-Project", str(tmp_path / "elsewhere"))
    assert Path(report["project"]) == tmp_path / "elsewhere"


def test_wrapper_does_not_put_the_pat_on_the_command_line(tmp_path: Path) -> None:
    """The whole point of the shim: the token stays out of the argument vector.

    When the caller supplies no ``-Pat``, the wrapper must forward no ``-Pat``
    either, so the maintained script resolves the credential from the
    environment it inherits. Forwarding an empty string instead would look
    equivalent and is not: the script tests ``$PSBoundParameters.ContainsKey``,
    and a bound empty value is a "PAT is required" failure.
    """
    report = _run_wrapper(tmp_path, pat_in_environment="env-token-not-a-real-pat")
    assert report["bound"] is False
    assert "Pat" not in report["forwarded"], (
        f"-Pat was forwarded although the caller never supplied it: "
        f"{report['forwarded']}"
    )
    assert set(report["forwarded"]) == {
        "Project",
        "RepoUrl",
        "GitName",
        "GitEmail",
        "GitExe",
    }
    # ...and the maintained script still finds the token, in the environment.
    assert report["source"] == "environment"
    assert report["resolved"] is True


def test_wrapper_without_any_pat_leaves_the_maintained_script_to_complain(
    tmp_path: Path,
) -> None:
    """With neither source available the credential is missing, not invented."""
    report = _run_wrapper(tmp_path)
    assert report["bound"] is False
    assert report["resolved"] is False


def test_wrapper_forwards_an_explicit_pat(tmp_path: Path) -> None:
    """An explicitly supplied token is forwarded: the caller asked for it."""
    report = _run_wrapper(tmp_path, "-Pat", "supplied-not-a-real-pat")
    assert report["bound"] is True
    assert report["source"] == "parameter"
    assert report["resolved"] is True


def test_wrapper_duplicates_no_deploy_logic() -> None:
    """The shim must stay a shim.

    Every guard in the maintained script is a guard only if there is exactly one
    implementation of it. A wrapper that grows its own URL validation, staged
    secret scan or clone step is a second, unreviewed, untested copy of the
    fail-closed sequence.
    """
    text = _WRAPPER.read_text(encoding="utf-8")
    assert "deploy_vpnparser.ps1" in text, "the wrapper must delegate"
    assert "$PSBoundParameters.ContainsKey('Pat')" in text
    assert "$splat['Pat'] = $Pat" in text
    assert "$splat = @{" in text, "the wrapper must splat, not pass positionally"
    for forbidden in (
        "Import-Module",
        "Assert-GitHubRepoUrl",
        "Get-StagedSecretFindings",
        "Test-ForbiddenDeployPath",
        "git clone",
        "& git",
    ):
        assert forbidden not in text, (
            f"the wrapper duplicates deploy logic ({forbidden})"
        )
    # It must not resolve the delegation target from a caller-supplied path:
    # the wrapper ships with the script, so its own directory is the only
    # honest answer.
    assert "Join-Path $PSScriptRoot 'deploy_vpnparser.ps1'" in text
