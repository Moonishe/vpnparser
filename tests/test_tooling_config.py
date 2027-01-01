"""Guards for the repository tooling configuration.

These invariants are easy to break silently: a stale pre-commit ``rev`` still
"succeeds" as a green commit hook that never actually ran, and a CI matrix that
drops the target platform still reports a green build.  Each assertion below
encodes a rule that was violated at least once in this repository.
"""

from __future__ import annotations

import base64
import copy
import json
import os
import re
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import Any

import pytest
import yaml

from src.aggregator.output import _watermark_link
from src.scheduler.settings import (
    SettingsValidationError,
    load_settings,
    load_settings_strict,
    validate_settings,
    validate_settings_paths,
    validate_settings_schema,
)

_ROOT = Path(__file__).resolve().parent.parent

# The deployment script's security guards live in tests/test_deploy_script.py,
# which drives the tracked tools/deploy_vpnparser.ps1. They used to sit here
# against a path outside the checkout and therefore skipped in every CI clone.

# The ruff/mypy versions the hooks must not fall behind.  The lint config in
# pyproject ignores selectors that only exist in modern ruff (RUF043, RUF059,
# ASYNC240, PLC0415); an older ruff aborts with "Unknown rule selector" and the
# hook protects nothing.  mypy 2.x reports a different error set than 1.x, so a
# 1.x hook disagrees with CI.
_MIN_RUFF = (0, 15, 13)
_MIN_MYPY = (2, 0)


def _version_tuple(raw: str) -> tuple[int, ...]:
    """Parse a dotted version, ignoring a leading ``v`` and any suffix."""
    cleaned = raw.lstrip("v").split("+")[0]
    parts: list[int] = []
    for chunk in cleaned.split("."):
        digits = ""
        for ch in chunk:
            if not ch.isdigit():
                break
            digits += ch
        if not digits:
            break
        parts.append(int(digits))
    return tuple(parts)


@pytest.fixture(scope="module")
def pyproject() -> dict[str, Any]:
    """Parsed pyproject.toml."""
    return tomllib.loads((_ROOT / "pyproject.toml").read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def precommit() -> dict[str, Any]:
    """Parsed .pre-commit-config.yaml."""
    data = yaml.safe_load(
        (_ROOT / ".pre-commit-config.yaml").read_text(encoding="utf-8")
    )
    assert isinstance(data, dict)
    return data


@pytest.fixture(scope="module")
def ci_workflow() -> dict[str, Any]:
    """Parsed .github/workflows/ci.yml."""
    data = yaml.safe_load(
        (_ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    )
    assert isinstance(data, dict)
    return data


@pytest.fixture(scope="module")
def update_workflow() -> dict[str, Any]:
    """Parsed .github/workflows/update.yml."""
    data = yaml.safe_load(
        (_ROOT / ".github/workflows/update.yml").read_text(encoding="utf-8")
    )
    assert isinstance(data, dict)
    return data


@pytest.fixture(scope="module")
def settings() -> dict[str, Any]:
    """Parsed config/settings.yaml."""
    data = yaml.safe_load((_ROOT / "config/settings.yaml").read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


@pytest.fixture(scope="module")
def source_list_types() -> set[str]:
    """List types actually configured in config/sources.json."""
    data = json.loads((_ROOT / "config/sources.json").read_text(encoding="utf-8"))
    return {str(e["list_type"]) for e in data["sources"] if e.get("list_type")}


@pytest.fixture(scope="module")
def readme() -> str:
    """Raw README.md text."""
    return (_ROOT / "README.md").read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def operations() -> str:
    """Raw docs/OPERATIONS.md text."""
    return (_ROOT / "docs/OPERATIONS.md").read_text(encoding="utf-8")


def _repo(precommit: dict[str, Any], name: str) -> dict[str, Any]:
    """Return the pre-commit repo entry whose URL ends with ``name``."""
    for entry in precommit["repos"]:
        if str(entry["repo"]).rstrip("/").endswith(name):
            return dict(entry)
    raise AssertionError(f"pre-commit repo {name} not configured")


def _dev_floor(pyproject: dict[str, Any], package: str) -> tuple[int, ...]:
    """Return the lower bound declared for ``package`` in the dev extra."""
    for spec in pyproject["project"]["optional-dependencies"]["dev"]:
        name, _, bound = str(spec).partition(">=")
        if name.strip().lower() == package:
            return _version_tuple(bound)
    raise AssertionError(f"{package} is not a dev dependency")


def _dev_specs(pyproject: dict[str, Any]) -> list[str]:
    return [str(s) for s in pyproject["project"]["optional-dependencies"]["dev"]]


def _steps(workflow: dict[str, Any]) -> list[dict[str, Any]]:
    """Return publish-job steps when a workflow has validation and publish jobs."""
    jobs = list(workflow["jobs"].values())
    if len(jobs) == 1:
        return [dict(step) for step in jobs[0]["steps"]]
    for job in jobs:
        names = {str(step.get("name", "")) for step in job.get("steps", [])}
        if "Run pipeline" in names:
            return [dict(step) for step in job["steps"]]
    raise AssertionError("workflow has no publish job")


def _named_step(workflow: dict[str, Any], name: str) -> dict[str, Any]:
    """Return the step the workflow calls *name*."""
    for job in workflow["jobs"].values():
        for step in job.get("steps", []):
            if str(step.get("name", "")) == name:
                return dict(step)
    raise AssertionError(f"workflow has no step named {name!r}")


def _setting_paths(node: Any, prefix: tuple[str, ...] = ()) -> list[tuple[str, ...]]:
    """Return the key path of every leaf in a parsed settings mapping.

    Args:
        node: Mapping, sequence or scalar to walk.
        prefix: Keys already traversed.

    Returns:
        One tuple of keys per leaf value; sequences count as leaves.
    """
    if not isinstance(node, dict):
        return [prefix]
    paths: list[tuple[str, ...]] = []
    for key, value in node.items():
        paths.extend(_setting_paths(value, (*prefix, str(key))))
    return paths


def _make_target(name: str) -> list[str]:
    """Return the recipe lines of Makefile target ``name`` (tabs stripped)."""
    lines = (_ROOT / "Makefile").read_text(encoding="utf-8").splitlines()
    recipe: list[str] = []
    collecting = False
    for line in lines:
        if line.startswith(f"{name}:"):
            collecting = True
            continue
        if collecting:
            if line.startswith("\t"):
                recipe.append(line.lstrip("\t"))
            elif line.strip():
                break
    return recipe


def _md_table_row(text: str, key: str) -> tuple[list[str], list[str]] | None:
    """Return (key spans, default spans) of the markdown row documenting ``key``.

    Args:
        text: Markdown document to scan.
        key: Setting name expected inside a code span of the Key column.

    Returns:
        Two lists of code-span contents (key column, default column), or
        ``None`` when no row documents the key.
    """
    for line in text.splitlines():
        if not line.startswith("|") or f"`{key}`" not in line:
            continue
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if len(cells) < 4:
            continue
        keys = re.findall(r"`([^`]+)`", cells[1])
        if key not in keys:
            continue
        return keys, re.findall(r"`([^`]+)`", cells[2])
    return None


# ---------------------------------------------------------------------------
# .pre-commit-config.yaml
# ---------------------------------------------------------------------------


def test_ruff_hook_is_new_enough_for_the_lint_config(
    precommit: dict[str, Any], pyproject: dict[str, Any]
) -> None:
    """The pinned ruff must understand every selector pyproject ignores."""
    rev = _version_tuple(_repo(precommit, "ruff-pre-commit")["rev"])
    assert rev >= _MIN_RUFF, f"ruff hook rev {rev} predates the configured selectors"
    assert _dev_floor(pyproject, "ruff") >= _MIN_RUFF


def test_mypy_hook_is_new_enough(
    precommit: dict[str, Any], pyproject: dict[str, Any]
) -> None:
    """The pinned mypy must match the major series CI installs."""
    rev = _version_tuple(_repo(precommit, "mirrors-mypy")["rev"])
    assert rev >= _MIN_MYPY, f"mypy hook rev {rev} disagrees with CI"
    assert _dev_floor(pyproject, "mypy") >= _MIN_MYPY


def test_hook_revs_match_dev_dependency_floors(
    precommit: dict[str, Any], pyproject: dict[str, Any]
) -> None:
    """Hook revs must not lag the versions declared for CI/local installs."""
    assert _version_tuple(_repo(precommit, "ruff-pre-commit")["rev"]) >= _dev_floor(
        pyproject, "ruff"
    )
    assert _version_tuple(_repo(precommit, "mirrors-mypy")["rev"]) >= _dev_floor(
        pyproject, "mypy"
    )


def test_mypy_hook_skips_tests(precommit: dict[str, Any]) -> None:
    """mypy gets explicit filenames, so tests/ must be filtered by the hook.

    ``[tool.mypy] exclude`` is ignored for files named on the command line, so
    without this the hook rejects any commit that touches tests/ under strict.
    """
    hook = next(
        h for h in _repo(precommit, "mirrors-mypy")["hooks"] if h["id"] == "mypy"
    )
    files = str(hook.get("files", ""))
    exclude = str(hook.get("exclude", ""))
    assert files.startswith("^src/") or "tests" in exclude


def test_mypy_hook_has_runtime_stub_dependencies(precommit: dict[str, Any]) -> None:
    """Every third-party import in src must resolve inside the hook venv."""
    hook = next(
        h for h in _repo(precommit, "mirrors-mypy")["hooks"] if h["id"] == "mypy"
    )
    deps = " ".join(str(d) for d in hook["additional_dependencies"]).lower()
    # maxminddb is imported by src/validators/geoip.py under strict=true: a
    # missing entry passed here failed every commit hook on geoip.py while
    # CI (which installs [dev]) passed.
    for package in ("httpx", "pyyaml", "python-socks", "python-dotenv", "maxminddb"):
        assert package in deps, f"mypy hook is missing {package}"


# ---------------------------------------------------------------------------
# .github/workflows/ci.yml
# ---------------------------------------------------------------------------


def test_ci_tests_run_on_windows(ci_workflow: dict[str, Any]) -> None:
    """Windows is a target platform, so the test matrix must cover it."""
    matrix = ci_workflow["jobs"]["test"]["strategy"]["matrix"]
    images = {str(o) for o in matrix["os"]}
    images.update(str(entry["os"]) for entry in matrix.get("include", []))
    assert "windows-latest" in images
    assert "ubuntu-latest" in images


def test_ci_test_job_uses_matrix_os(ci_workflow: dict[str, Any]) -> None:
    """A multi-OS matrix is useless unless runs-on reads it."""
    assert ci_workflow["jobs"]["test"]["runs-on"] == "${{ matrix.os }}"


#: Jobs whose verdict depends on the running interpreter. Ruff resolves rules per
#: target version, mypy resolves stdlib stubs per version, and pip-audit audits
#: the *installed* set — so each of these can pass on one version and fail on
#: another while the tests pass everywhere.
_VERSION_SENSITIVE_JOBS = ("lint", "typecheck", "security")


def _tested_pythons(ci_workflow: dict[str, Any]) -> set[str]:
    """The interpreters the test job runs, read from the test job itself.

    Not restated: a hard-coded list would let the supported range shrink (or
    widen) with the guard still green, which is the exact failure this exists to
    prevent — the matrix that was pinned to 3.12 while the tests covered three
    interpreters.
    """
    matrix = ci_workflow["jobs"]["test"]["strategy"]["matrix"]
    versions = {str(version) for version in matrix.get("python-version", [])}
    for entry in matrix.get("include", []):
        if "python-version" in entry:
            versions.add(str(entry["python-version"]))
    return versions


@pytest.mark.parametrize("job", _VERSION_SENSITIVE_JOBS)
def test_version_sensitive_jobs_cover_every_tested_interpreter(
    ci_workflow: dict[str, Any],
    job: str,
) -> None:
    """Ruff, mypy and pip-audit must run on the interpreters the tests run on.

    Each of these three was pinned to 3.12 while the test matrix covered 3.11,
    3.12 and 3.13, so a tree that was green on 3.12 shipped a lint or type
    failure on the other two and CI said nothing: the checks that would have
    caught it never ran there. Asserted against the test job's own matrix, and
    on the ``python-version`` the setup step is handed, because a matrix whose
    value is not wired into the step is a no-op — the same trap
    :func:`test_ci_test_job_uses_matrix_os` pins for ``runs-on``.
    """
    spec = ci_workflow["jobs"][job]
    matrix = spec.get("strategy", {}).get("matrix", {})
    versions = {str(version) for version in matrix.get("python-version", [])}
    tested = _tested_pythons(ci_workflow)
    assert versions, f"{job} has no python-version matrix"
    assert tested, "the test job declares no interpreters to compare against"
    assert tested <= versions, (
        f"{job} runs on {sorted(versions)}; the test matrix covers {sorted(tested)}"
    )
    setup = next(
        step
        for step in spec["steps"]
        if str(step.get("uses", "")).startswith("actions/setup-python")
    )
    assert setup["with"]["python-version"] == "${{ matrix.python-version }}", (
        f"{job} builds a version matrix the setup step does not read"
    )
    # fail-fast off: one version failing must not cancel the others, or the
    # report says "3.13 cancelled" instead of "3.13 failed".
    assert spec.get("strategy", {}).get("fail-fast") is False, (
        f"{job} cancels the other interpreters on the first failure"
    )


def test_secret_scan_does_not_use_event_before(ci_workflow: dict[str, Any]) -> None:
    """github.event.before is unresolvable on branch creation and force-push."""
    steps = ci_workflow["jobs"]["security"]["steps"]
    scan = next(s for s in steps if "trufflehog" in str(s.get("uses", "")))
    rendered = yaml.safe_dump(scan)
    assert "github.event.before" not in rendered
    assert "github.event.after" not in rendered


# ---------------------------------------------------------------------------
# pyproject.toml
# ---------------------------------------------------------------------------


def test_coverage_gate_guards_against_regression(pyproject: dict[str, Any]) -> None:
    """The gate must sit near actual coverage, not far below it.

    Measured coverage is ~99%; a gate in the low nineties leaves room to delete
    a whole module's tests (``xray_probe.py`` alone is ~480 statements) without
    turning the build red.
    """
    addopts = [str(o) for o in pyproject["tool"]["pytest"]["ini_options"]["addopts"]]
    gates = [o for o in addopts if o.startswith("--cov-fail-under=")]
    assert len(gates) == 1
    assert float(gates[0].split("=", 1)[1]) >= 97.0


# ---------------------------------------------------------------------------
# Makefile
# ---------------------------------------------------------------------------


def test_makefile_typecheck_and_python_are_portable() -> None:
    """The main dev targets must work on Windows, the project's own platform."""
    text = (_ROOT / "Makefile").read_text(encoding="utf-8")
    assert "--cache-dir=/dev/null" not in text, "no /dev/null on Windows"
    assert "PYTHON := python3" not in text, "python3 is a MS Store stub on Windows"
    assert "PYTHON ?=" in text, "PYTHON must be overridable from the command line"


def test_makefile_has_no_trufflehog_module_call() -> None:
    """trufflehog v3 is a Go binary and is not a dev dependency."""
    text = (_ROOT / "Makefile").read_text(encoding="utf-8")
    assert "-m trufflehog" not in text
    assert "trufflehog" not in " ".join(
        line for line in text.splitlines() if not line.lstrip().startswith("#")
    )


def test_trufflehog_is_not_a_declared_dev_dependency(pyproject: dict[str, Any]) -> None:
    """Guard against re-adding it as if it were installable from PyPI."""
    assert not [s for s in _dev_specs(pyproject) if "trufflehog" in s.lower()]


def test_makefile_clean_is_portable() -> None:
    """``make clean`` must also clean on Windows, where find/rm do not exist."""
    recipe = _make_target("clean")
    assert recipe, "Makefile has no clean target"
    body = "\n".join(recipe)
    assert "find " not in body, "Windows find.exe knows neither -type nor -exec"
    assert "rm -rf" not in body, "cmd.exe/PowerShell ship no rm"
    assert "/dev/null" not in body, "not a valid redirect target on Windows"
    assert "$(PYTHON) -c" in body, "cleanup must run through the interpreter"


def test_makefile_clean_removes_generated_and_stray_artifacts() -> None:
    """Everything `clean` claims to remove has to be in the recipe.

    The recipe grew one command per class of leftover because each class was
    found by hand: a stale ``build/lib`` snapshot, a ``vpnparser-e2e-*``
    directory a failed ``e2e_run.py`` left in the checkout, ``output/`` probe
    files, and two zero-byte files that are pure shell accidents (``$null`` from
    a POSIX redirect that cmd.exe turned into a name, and a glob slip). A
    cleanup target that quietly stops covering one of them is indistinguishable
    from a clean tree until someone goes looking.
    """
    body = "\n".join(_make_target("clean"))
    for fragment, why in (
        ("__pycache__", "byte-code caches"),
        ("*.egg-info", "editable-install metadata"),
        ("build", "the stale build/lib snapshot"),
        (".hypothesis", "the hypothesis example database"),
        ("*.err", "captured stderr of a run nobody read"),
        ("*.log", "captured stdout of a run nobody read"),
        ("vpnparser-e2e-*", "e2e_run.py scratch fixtures"),
        ("chk_run_*", "chk_run.py scratch fixtures"),
        ("chk_agg_*", "chk_agg.py scratch fixtures"),
        ("output/health-history.json", "probe scratch state, not a subscription"),
        ("output/proxy-health-history.json", "probe scratch state, not a subscription"),
        ("output/*.lock", "transient lock files"),
        ("chr(36) + 'null'", "the `$null` redirect accident"),
        ("0)(p.read_bytes())", "the `0)(...)` glob-slip accident"),
    ):
        assert fragment in body, f"make clean does not cover {why} ({fragment})"
    # The generated subscriptions in output/ are what this project publishes;
    # a local run may still need them.
    assert "output/subscription" not in body
    assert "output/*.txt" not in body


def test_gitignore_covers_the_redirect_accidents() -> None:
    """`$null` and `0)(p.read_bytes())` must never be committable.

    A name that reads like a shell expression is exactly the kind of file a
    reviewer waves through, and `cmd.exe` has no `/dev/null`, so a POSIX-style
    `2>$null` is a recipe that produces one. Listed by name so a recurrence is
    ignored rather than reviewed.
    """
    gitignore = (_ROOT / ".gitignore").read_text(encoding="utf-8")
    for name in ("$null", "0)(p.read_bytes())", "*.err"):
        assert re.search(rf"(?m)^{re.escape(name)}$", gitignore), (
            f".gitignore does not cover {name!r}"
        )
    # And it must not have been done with a pattern so broad it swallows real
    # files: `*.log` is already there, `*.null` would hide a real artifact.
    assert not re.search(r"(?m)^\*\.null$", gitignore)


def test_no_generated_artifact_is_left_in_the_checkout() -> None:
    """The tree must be free of the debris a run leaves behind.

    The tracked-ness of `build/` is asserted separately — that is the case that
    matters, a stale snapshot of `src/` that lint and typecheck would read twice
    and a reviewer could approve a diff against — as is its removal by
    `make clean`. What is asserted here is the residue no legitimate command
    produces: the tool scratch directories and the two zero-byte redirect
    accidents. A present `vpnparser-e2e-*` is a whole run's fixtures sitting in
    the tree, and a `$null` file is invisible in a diff of the files that
    matter.

    `vpnparser.egg-info/` is deliberately not asserted: the editable install
    every CI job performs creates it, and the suite cannot import `src` without
    it. The same goes for the caches the run itself produces
    (`.hypothesis`, `.pytest_cache`, `.mypy_cache`, `.coverage`).
    """
    git = shutil.which("git")
    if git is not None and (_ROOT / ".git").exists():
        tracked = (
            subprocess.run(
                [git, "ls-files", "-z"],
                cwd=_ROOT,
                capture_output=True,
                check=False,
            )
            .stdout.decode(errors="replace")
            .split("\0")
        )
        for prefix in ("build/", "dist/"):
            assert not [p for p in tracked if p.startswith(prefix)], (
                f"{prefix} is tracked"
            )
    for pattern in _TOOL_SCRATCH_GLOBS:
        leftovers = sorted(p.name for p in _ROOT.glob(pattern))
        assert not leftovers, f"tool scratch directories left behind: {leftovers}"
    for name in ("$null", "0)(p.read_bytes())", "facts_history.json"):
        assert not (_ROOT / name).exists(), f"{name} is present in the checkout root"


def test_generated_build_tree_is_never_tracked_shipped_or_linted() -> None:
    """``build/lib/src`` is a stale snapshot of ``src/`` and must stay out.

    ``python -m build`` leaves a full copy of the package tree under
    ``build/lib``. It is generated, it is not ignored by ruff's own defaults
    outside a git checkout, and it goes stale: measured on this tree, 41 of the
    62 copied modules had drifted from ``src/``, so a second, older copy of
    every module sits next to the real one. Tracking it would lint and
    typecheck the same code twice and let a reviewer approve a diff against a
    stale copy.
    """
    gitignore = (_ROOT / ".gitignore").read_text(encoding="utf-8")
    assert re.search(r"(?m)^build/$", gitignore), "build/ must stay gitignored"

    # make clean must remove it, otherwise a stale copy outlives the run that
    # produced it.
    assert "'build'" in "\n".join(_make_target("clean"))

    pyproject = tomllib.loads((_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    excluded = pyproject["tool"]["ruff"].get("extend-exclude") or []
    assert "build" in excluded, (
        "ruff must not lint build/lib: a bare `ruff check .` reported 93 "
        "phantom errors from the copy"
    )
    # The wheel packages an explicit list rooted at src/, so a stray build/
    # cannot be picked up by a discovery-based build either.
    packages = pyproject["tool"]["setuptools"]["packages"]
    assert packages and all(pkg == "src" or pkg.startswith("src.") for pkg in packages)

    # A present build/ is tolerated (it is generated), but it must not be
    # importable as a second source of truth, and no comment may claim it is.
    for path in (_ROOT / "pyproject.toml", _ROOT / ".gitignore", _ROOT / "Makefile"):
        text = path.read_text(encoding="utf-8")
        assert "byte-identical" not in text, (
            f"{path.name} claims the generated build tree is byte-identical to src/"
        )


# ---------------------------------------------------------------------------
# .github/workflows/update.yml
# ---------------------------------------------------------------------------


def test_xray_install_verifies_before_unattended_extraction(
    update_workflow: dict[str, Any],
) -> None:
    script = _named_step(update_workflow, "Install Xray core")["run"]
    extracts = [
        line.strip()
        for line in script.splitlines()
        if line.strip().startswith("unzip ")
    ]
    assert extracts == ['unzip -q -o "$archive" -d bin/xray']
    verify = script.index("sha256sum -c /tmp/xray.sha256")
    assert script.index("curl ") < verify < script.index(extracts[0])


def test_publish_failure_gate_stays_separate_from_the_notification(
    update_workflow: dict[str, Any],
) -> None:
    """A failed publish must still fail the job, and be announced as failed.

    run-summary.json carries the publish state (``publish.state``,
    ``status: publish_failed``), and the notifier turns it into the message
    headline, so the notification no longer needs the exit-code gate to stay
    honest: it reports "Публикация не удалась" rather than a fresh
    subscription.  What must not change is the *gate* — the job still has to
    go red, and in its own step, so a failed publish is never mistaken for a
    green run.
    """
    names = [str(step.get("name", "")) for step in _steps(update_workflow)]
    assert "Fail on publish or verification error" in names
    assert "Telegram notify" in names
    gate = _named_step(update_workflow, "Fail on publish or verification error")
    assert str(gate.get("if", "")).startswith("always()")
    assert "steps.pipeline.outputs.exit_code == '3'" in str(gate["if"])
    assert "steps.verify.outcome == 'failure'" in str(gate["if"])
    assert "steps.verify_github.outcome == 'failure'" in str(gate["if"])
    assert "exit 1" in str(gate["run"])
    # The notifier's own headline is the guard that lets it run on a failed
    # publish; it must be told to read the summary, not to assume success.
    notify = _named_step(update_workflow, "Telegram notify")
    assert "output/run-summary.json" in str(notify["run"])


def test_notification_fires_on_every_completed_publishing_run(
    update_workflow: dict[str, Any],
) -> None:
    """A run that published nothing still has to reach the chat.

    ``steps.pipeline.outputs.published`` is 'false' for a metadata-only,
    unchanged or degraded run — those are exactly the runs an operator needs
    to hear about, and they were the ones the gate silently dropped.  The
    notification is now keyed on the pipeline having *finished* (exit 0 = ok,
    exit 3 = publish failed) and on a run summary existing to report; the
    publish-failure gate is a separate step (see the test above).
    """
    notify = _named_step(update_workflow, "Telegram notify")
    condition = str(notify.get("if", ""))
    assert "steps.pipeline.outputs.exit_code == '0'" in condition
    assert "steps.pipeline.outputs.exit_code == '3'" in condition
    assert "inputs.skip_publish != true" in condition
    assert "hashFiles('output/run-summary.json') != ''" in condition
    # `published` was the defect: it is 'false' for every non-publishing run.
    assert "steps.pipeline.outputs.published" not in condition
    # `always()` is required, not merely allowed: the exit-code gate step
    # fails the job *before* this one, and without it the implicit
    # success() check would skip the alert on exactly the runs it must cover.
    assert condition.lstrip().startswith("always()")
    # configs_count is exported by the verification step only, which is
    # skipped for dry runs; the count must therefore have a default or the
    # CLI dies on an empty --configs.
    assert "${configs_count:-0}" in str(notify["run"])


def test_new_telegram_posts_require_a_verified_publication(
    update_workflow: dict[str, Any],
) -> None:
    notify = _named_step(update_workflow, "Telegram notify")
    assert " ".join(notify["env"]["TELEGRAM_EDIT_REPORT"].split()) == (
        "${{ steps.pipeline.outputs.exit_code == '0' "
        "&& steps.pipeline.outputs.published == 'true' "
        "&& steps.verify.outcome == 'success' "
        "&& steps.verify_github.outcome == 'success' && '0' || '1' }}"
    )


def test_github_verification_uses_the_publish_target_and_final_summary(
    update_workflow: dict[str, Any],
) -> None:
    pipeline = _named_step(update_workflow, "Run pipeline")
    verify = _named_step(update_workflow, "Verify GitHub output")
    notify = _named_step(update_workflow, "Telegram notify")
    assert verify["id"] == "verify_github"
    assert verify["if"].split() == [
        "!cancelled()",
        "&&",
        "inputs.skip_publish",
        "!=",
        "true",
        "&&",
        "steps.pipeline.outputs.exit_code",
        "==",
        "'0'",
    ]
    for variable in ("GITHUB_OWNER", "GITHUB_BRANCH", "GITHUB_TOKEN"):
        assert verify["env"][variable] == pipeline["env"][variable]
    assert verify["run"] == (
        "python -m src.publisher.verify --settings config/settings.yaml "
        "--summary output/run-summary.json"
    )
    assert notify["env"]["GITHUB_VERIFICATION_OUTCOME"] == (
        "${{ steps.verify_github.outcome }}"
    )
    assert '[ "$GITHUB_VERIFICATION_OUTCOME" = failure ]' in notify["run"]
    assert "--github-verification-failed" in notify["run"]
    assert "--publish-state" not in notify["run"]


def test_dry_run_does_not_save_shared_caches(update_workflow: dict[str, Any]) -> None:
    steps = _steps(update_workflow)
    cache_saves = [
        step
        for step in steps
        if str(step.get("uses", "")).startswith("actions/cache/save@")
    ]
    assert len(cache_saves) == 6
    for step in cache_saves:
        assert "inputs.skip_publish != true" in step["if"]
        assert "hashFiles(" in step["if"]
    for step in steps:
        if str(step.get("uses", "")).startswith("actions/setup-python@"):
            assert (
                step["with"]["cache"]
                == "${{ inputs.skip_publish != true && 'pip' || '' }}"
            )


def test_update_failure_artifact_contains_only_diagnostics(
    update_workflow: dict[str, Any],
) -> None:
    upload = _named_step(update_workflow, "Upload failure artifacts")
    assert upload["if"] == "failure()"
    assert set(upload["with"]["path"].splitlines()) == {
        "output/run-summary.json",
        "output/health-history.json",
        "output/stats-history.json",
    }


def test_publishing_workflow_queues_instead_of_cancelling(
    update_workflow: dict[str, Any],
) -> None:
    """Cancelling mid-publish leaves a half-updated set of subscriptions."""
    concurrency = update_workflow["concurrency"]
    assert concurrency["cancel-in-progress"] is False


def test_publish_and_notify_read_the_same_branch(
    update_workflow: dict[str, Any],
    settings: dict[str, Any],
) -> None:
    """The published branch and the linked branch must be one variable.

    ``PipelineRunner._publish`` reads ``GITHUB_BRANCH`` and falls back to
    ``main``; ``src.repo_info.github_branch`` builds the raw links from the same
    variable but also accepts GitHub's own ``GITHUB_REF_NAME``.  Passing it to
    the notify step only made a dispatch from a feature ref publish to the
    default branch while advertising links to the ref where nothing landed.
    """
    pipeline = _named_step(update_workflow, "Run pipeline")
    notify = _named_step(update_workflow, "Telegram notify")
    branch = str(pipeline.get("env", {}).get("GITHUB_BRANCH", ""))
    assert branch, "the publishing step does not pin GITHUB_BRANCH"
    assert branch == str(notify.get("env", {}).get("GITHUB_BRANCH", "")), (
        "publish and notification advertise different branches"
    )
    assert "branch" not in settings["publisher"], (
        "publisher.branch would override GITHUB_BRANCH for publishing only"
    )


def test_skip_publish_run_never_reaches_the_publisher(
    update_workflow: dict[str, Any],
) -> None:
    """A run with ``skip_publish`` must not publish anything."""
    skip = _named_step(update_workflow, "Run pipeline without publishing")
    publish = _named_step(update_workflow, "Run pipeline")
    normalize = _named_step(update_workflow, "Select pipeline outcome")
    skip_script = str(skip["run"])
    publish_script = str(publish["run"])
    assert skip.get("if") == "inputs.skip_publish == true"
    assert publish.get("if") == "inputs.skip_publish != true"
    assert normalize.get("if") == "always()"
    assert 'echo "published=false"' in skip_script
    assert 'echo "published=${published}"' in publish_script
    assert "published=true" in publish_script
    assert "--publish" not in skip_script
    assert "--publish" in publish_script
    assert skip_script.count("); code=$?") == 2
    assert publish_script.count("); code=$?") == 2
    # The notifier reads the *selected* step's outputs, never one branch's:
    # a dry run must not be evaluated against the publishing step, and vice
    # versa.
    notify_condition = str(
        _named_step(update_workflow, "Telegram notify").get("if", "")
    )
    assert "steps.pipeline_publish.outputs" not in notify_condition
    assert "steps.pipeline_skip.outputs" not in notify_condition
    assert "steps.pipeline.outputs" in notify_condition


def test_verify_output_only_runs_for_publishing_runs(
    update_workflow: dict[str, Any],
) -> None:
    """A dry run's short output is not a post-publish symptom.

    ``skip_publish`` writes the same local files but never touches the
    repository, so a count below ``min_publish_configs`` there says nothing
    about what subscribers receive.  The un-gated step still failed, and the
    failure surfaced through the post-publish failure gate as a stale publish —
    failing a run that deliberately published nothing.
    """
    verify = _named_step(update_workflow, "Verify output")
    assert verify.get("if") == "inputs.skip_publish != true"
    # The step that turns a verification failure into a red job keys off the
    # step's outcome, so a skipped verify can never look like a failure.
    gate = str(
        _named_step(update_workflow, "Fail on publish or verification error")["if"]
    )
    assert "steps.verify.outcome == 'failure'" in gate


def test_verify_output_fails_on_an_empty_run_regardless_of_the_floor(
    update_workflow: dict[str, Any],
) -> None:
    """A 0-config run is a stale publish, and the count floor cannot say so.

    The pipeline withholds every empty/watermark-only subscription artifact
    whatever ``publisher.min_publish_configs`` is, so with the documented
    ``min_publish_configs: 0`` opt-out the old ``CONFIGS < MIN_PUBLISH`` check
    (``0 < 0``) never fired and an empty run went green while subscribers kept
    the previous subscription. The zero check is unconditional and runs first.
    """
    script = str(_named_step(update_workflow, "Verify output")["run"])
    assert 'if [ "$CONFIGS" -le 0 ]; then' in script
    # It must come before the configurable floor, which 0 defeats.
    assert script.index('"$CONFIGS" -le 0') < script.index(
        '"$CONFIGS" -lt "$MIN_PUBLISH"'
    )


@pytest.mark.parametrize(
    "case, expected", [("links", "2"), ("watermark", "0"), ("invalid", "0")]
)
def test_verify_output_counts_only_real_links_in_base64(
    update_workflow: dict[str, Any],
    tmp_path: Path,
    case: str,
    expected: str,
) -> None:
    script = _named_step(update_workflow, "Verify output")["run"]
    body = script.split('CONFIGS=$(python -c "\n', 1)[1].split('\n")', 1)[0]
    output = tmp_path / "output"
    output.mkdir()
    watermark = f"  {_watermark_link()} "
    decoded = (
        f"{watermark}\r\n\tvless://fixture\u2028\u2029ss://fixture \nno link"
        if case == "links"
        else watermark
    )
    encoded = base64.b64encode(decoded.encode("utf-8")).decode("ascii")
    wrapped = f" {encoded[:15]} \r\n\t{encoded[15:]}\n"
    (output / "subscription.txt").write_text(
        "invalid base64?" if case == "invalid" else wrapped, encoding="utf-8"
    )
    env = {**os.environ, "PYTHONPATH": str(_ROOT)}
    result = subprocess.run(
        [sys.executable, "-c", body],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=20,
        check=True,
    )
    assert result.stdout.strip() == expected


def test_dead_workflow_plumbing_is_removed(
    update_workflow: dict[str, Any],
) -> None:
    """Nothing may consume ``INPUT_SKIP_PUBLISH`` or ``run_status``.

    ``INPUT_SKIP_PUBLISH`` was exported by both pipeline steps and read by
    nothing: the dry-run branch is chosen by the step's own ``if:``, and
    ``--publish`` on the command line is what actually publishes.  It looked
    like a switch the pipeline honoured.  ``run_status`` was written to
    ``$GITHUB_ENV`` by the verification step and read by no step either.
    """
    publish_steps = [
        _named_step(update_workflow, "Run pipeline"),
        _named_step(update_workflow, "Run pipeline without publishing"),
    ]
    for step in publish_steps:
        assert "INPUT_SKIP_PUBLISH" not in str(step.get("env", {})), (
            "INPUT_SKIP_PUBLISH is exported but never read"
        )
    scripts = "\n".join(str(step.get("run", "")) for step in _steps(update_workflow))
    assert "run_status=" not in scripts
    # The status is still reported, just not exported to a later step.
    verify_script = str(_named_step(update_workflow, "Verify output")["run"])
    assert "Run status: $STATUS" in verify_script


def test_pipeline_exit_code_is_captured_on_the_invocation_line(
    update_workflow: dict[str, Any],
) -> None:
    """code=$? must read the interpreter, not a trailing assignment.

    With `published=true` as the branch's last command, `code=$?` after the
    if/else block always read 0: every pipeline failure (exit 1 crash, exit 3
    stale publish) reported green, the publish failure gate was dead code, and
    a notification advertised an update that never landed.
    """
    script = str(_named_step(update_workflow, "Run pipeline")["run"])
    body = "\n".join(
        line for line in script.splitlines() if not line.strip().startswith("#")
    )
    # After the closing fi of the if/elif/else block the exit code must
    # already be captured: no bare `code=$?` may follow it.
    tail = body[body.rindex("\nfi") :]
    assert "code=$?" not in tail, "exit code read after the branch block"
    assert body.count("); code=$?") == 2
    assert "--revalidate-published --publish" in body
    assert "--run --publish" in body
    assert 'echo "exit_code=${code}"' in body


def test_full_run_cron_cannot_starve_the_fast_track(
    update_workflow: dict[str, Any],
) -> None:
    """The full-run cadence must leave queue slots for the fast-track cron.

    A pending run exists only once its own trigger fired, and GitHub
    supersedes older pending runs: with an hourly full run there was ALWAYS
    a pending full run ahead of the minute-41 fast-track, which could
    therefore almost never start. With the full run at every 3h the fast
    track starts immediately (or right after the in-flight run).
    """
    on = update_workflow.get("on") or update_workflow[True]
    crons = [
        str(entry["cron"])
        for entry in on["schedule"]
        if isinstance(entry, dict) and "cron" in entry
    ]
    full = next(c for c in crons if not c.startswith("41 "))
    fast = next(c for c in crons if c.startswith("41 "))
    # Full run: every 3 hours (field 2 = "*/3"), not hourly.
    assert full.split()[1] == "*/3", f"full-run cadence too fast: {full}"
    assert fast.split()[1] == "*", f"fast track is not hourly: {fast}"


def test_mmdb_checksum_matches_between_workflow_and_settings(
    update_workflow: dict[str, Any],
    settings: dict[str, Any],
) -> None:
    """The GeoIP pin lives in two files and must never drift.

    ``update.yml`` keys the database cache on the checksum while
    ``settings.yaml`` is what ``ensure_geoip_database`` verifies the download
    against: a drift means the cache serves a file the pipeline then rejects
    (or the other way round), and the run silently loses GeoIP enrichment.
    """
    workflow_sha = str(update_workflow["env"]["MMDB_SHA256"]).strip().lower()
    settings_sha = str(settings["validator"]["geoip_mmdb_sha256"]).strip().lower()
    assert workflow_sha, "update.yml does not pin MMDB_SHA256"
    assert workflow_sha == settings_sha, (
        "MMDB_SHA256 in update.yml and validator.geoip_mmdb_sha256 in "
        "settings.yaml have drifted apart"
    )


def test_codeowners_covers_the_binary_checksum_pins() -> None:
    """The checksum files are the supply-chain gate for the executed binaries.

    ``update.yml`` refuses to install Xray/sing-box without a matching
    ``.github/*.sha256``, so an unreviewed edit to those files is equivalent
    to executing an unverified binary.
    """
    text = (_ROOT / "CODEOWNERS").read_text(encoding="utf-8")
    for path in (".github/xray.sha256", ".github/singbox.sha256"):
        assert path in text, f"CODEOWNERS does not protect {path}"


def test_update_workflow_secret_env_is_mutually_exclusive(
    update_workflow: dict[str, Any],
) -> None:
    steps = update_workflow["jobs"]["publish"]["steps"]
    skip = next(step for step in steps if step.get("id") == "pipeline_skip")
    publish = next(step for step in steps if step.get("id") == "pipeline_publish")
    assert skip["if"] == "inputs.skip_publish == true"
    assert publish["if"] == "inputs.skip_publish != true"
    skip_env = yaml.safe_dump(skip.get("env", {}))
    publish_env = yaml.safe_dump(publish.get("env", {}))
    assert "GITHUB_TOKEN" not in skip_env
    assert "LLM_API_KEY" not in skip_env
    assert "secrets." not in skip_env
    assert "GITHUB_TOKEN" in publish_env
    assert "LLM_API_KEY" in publish_env
    raw = (_ROOT / ".github/workflows/update.yml").read_text(encoding="utf-8")
    assert "inputs.skip_publish == true && '' || secrets" not in raw
    assert update_workflow["jobs"]["publish"]["needs"] == "validate"


# ---------------------------------------------------------------------------
# .github/workflows/ci.yml
# ---------------------------------------------------------------------------


def test_ci_jobs_have_explicit_timeouts(ci_workflow: dict[str, Any]) -> None:
    """Without a timeout a hung test holds a runner for GitHub's 6h default."""
    for name, job in ci_workflow["jobs"].items():
        timeout = job.get("timeout-minutes")
        assert isinstance(timeout, int), f"job {name} has no timeout-minutes"
        assert 0 < timeout <= 60, f"job {name} timeout {timeout} is not a guard rail"


def test_ci_setup_python_steps_cache_pip(ci_workflow: dict[str, Any]) -> None:
    """Seven jobs re-installing httpx/mypy/ruff from PyPI on every run is waste.

    The cache key must be built from the file the install actually reads.
    Every job here runs ``pip install --require-hashes -r
    requirements-dev.lock``; keying the cache on ``pyproject.toml`` means a
    dependabot bump of the lock file does not invalidate the cache, so a stale
    wheel set is served to a run that must install different pinned versions —
    which is exactly the case where the cache has to miss.
    """
    setups = [
        step
        for job in ci_workflow["jobs"].values()
        for step in job["steps"]
        if "setup-python" in str(step.get("uses", ""))
    ]
    assert setups
    for step in setups:
        assert step["with"].get("cache") == "pip"
        paths = step["with"].get("cache-dependency-path")
        if isinstance(paths, str):
            paths = [paths]
        assert paths, "a pip cache with no dependency path is keyed on nothing"
        assert "requirements-dev.lock" in paths, (
            f"pip cache is keyed on {paths}, but the install reads "
            "requirements-dev.lock"
        )
        assert "pyproject.toml" not in paths, (
            "pyproject.toml carries no resolved versions, so it cannot key a "
            "hash-pinned install"
        )


# ---------------------------------------------------------------------------
# mypy configuration (pyproject + hook must agree)
# ---------------------------------------------------------------------------


def test_mypy_hook_does_not_relax_missing_imports(precommit: dict[str, Any]) -> None:
    """The hook must not be weaker than the ``mypy src`` CI step.

    mirrors-mypy defaults to ``--ignore-missing-imports --scripts-are-modules``,
    so without an explicit ``args`` an import with no stubs passes the commit
    hook and fails CI.
    """
    hook = next(
        h for h in _repo(precommit, "mirrors-mypy")["hooks"] if h["id"] == "mypy"
    )
    assert "args" in hook, "mirror default args apply unless overridden"
    assert "--ignore-missing-imports" not in [str(a) for a in hook["args"]]


def test_mypy_has_no_ignore_missing_imports_overrides(
    pyproject: dict[str, Any],
) -> None:
    """Overrides for typed packages are dead weight and hide missing stubs.

    httpx, python-socks and python-dotenv ship ``py.typed``; PyYAML is covered
    by types-PyYAML.  mypy prints ``unused section(s)`` for the leftovers on
    every partial run, which is exactly how the pre-commit hook invokes it.
    """
    overrides = pyproject["tool"]["mypy"].get("overrides", [])
    relaxed = [
        o["module"]
        for o in overrides
        if o.get("ignore_missing_imports") and not str(o["module"]).startswith("src")
    ]
    assert not relaxed, f"unnecessary ignore_missing_imports for {relaxed}"


def test_yaml_stubs_are_a_dev_dependency(pyproject: dict[str, Any]) -> None:
    """CI installs only the dev extra, so the stubs must live there.

    With the stubs missing locally-only, ``mypy src`` in CI types every
    ``yaml.*`` result as ``Any`` while the pre-commit hook (which installs them)
    sees the real signatures — two different verdicts from one config.
    """
    specs = [s.lower() for s in _dev_specs(pyproject)]
    assert any(s.startswith("types-pyyaml") for s in specs)


# ---------------------------------------------------------------------------
# ruff configuration
# ---------------------------------------------------------------------------

#: Per-file ignores that matched nothing when they were last measured with
#: ``ruff check --isolated --select <rule> <path>``.  A dead ignore silences the
#: first real violation someone adds, so they stay out of the table.
_DEAD_RUFF_IGNORES = {
    "src/notify/telegram.py": ["TRY003"],
    "src/scheduler/stages/liveness.py": ["RUF001"],
    "src/validators/geoip.py": ["TRY003"],
    "tests/*": ["S306", "UP041"],
}


def test_ruff_per_file_ignores_have_no_dead_entries(pyproject: dict[str, Any]) -> None:
    """Known-dead ignores must not come back."""
    table = pyproject["tool"]["ruff"]["lint"]["per-file-ignores"]
    for path, rules in _DEAD_RUFF_IGNORES.items():
        configured = [str(r) for r in table.get(path, [])]
        for rule in rules:
            assert rule not in configured, f"{path}: {rule} matches nothing"


# ---------------------------------------------------------------------------
# runtime dependencies
# ---------------------------------------------------------------------------

#: Distribution name -> module name actually imported by src/.
_RUNTIME_IMPORT_NAMES = {
    "h11": "h11",
    "maxminddb": "maxminddb",
    "httpx": "httpx",
    "pyyaml": "yaml",
    "python-socks": "python_socks",
    "python-dotenv": "dotenv",
}


def test_runtime_dependencies_are_imported_by_src(pyproject: dict[str, Any]) -> None:
    """Every runtime dependency must be used.

    An unused dependency is installed in each CI job and by every operator;
    ``aiodns`` also dragged in the compiled ``pycares``, which needs a toolchain
    wherever no wheel exists.
    """
    sources = "\n".join(
        path.read_text(encoding="utf-8") for path in (_ROOT / "src").rglob("*.py")
    )
    for spec in pyproject["project"]["dependencies"]:
        dist = re.split(r"[<>=!\[;]", str(spec), maxsplit=1)[0].strip().lower()
        module = _RUNTIME_IMPORT_NAMES.get(dist)
        assert module, f"undocumented runtime dependency {dist!r}"
        assert re.search(rf"^\s*(import|from) {module}\b", sources, re.MULTILINE), (
            f"{dist} is declared but never imported by src/"
        )


# ---------------------------------------------------------------------------
# .gitignore
# ---------------------------------------------------------------------------


def _glob_to_regex(pattern: str, *, anchored: bool) -> re.Pattern[str]:
    """Translate the gitignore glob subset this repository uses.

    Args:
        pattern: One gitignore line, stripped of its ``!``/``/`` decoration.
        anchored: Whether the pattern is tied to the .gitignore's directory.

    Returns:
        A pattern that matches one path (not a directory) below the root.
    """
    out: list[str] = []
    index = 0
    while index < len(pattern):
        char = pattern[index]
        if pattern.startswith("**/", index):
            out.append("(?:.*/)?")
            index += 3
        elif pattern.startswith("**", index):
            out.append(".*")
            index += 2
        elif char == "*":
            out.append("[^/]*")
            index += 1
        elif char == "?":
            out.append("[^/]")
            index += 1
        else:
            out.append(re.escape(char))
            index += 1
    prefix = "" if anchored else "(?:.*/)?"
    return re.compile(f"^{prefix}{''.join(out)}$")


def _gitignore_decides(text: str, relative: str) -> bool:
    """Whether ``.gitignore`` marks ``relative`` ignored, without git.

    A hand-rolled subset, used so the secret-file guard does not need a git
    binary: the rule that ``cp .env .env.bak`` before a rotation must not become
    a commit was previously skipped on any machine without a checkout, which is
    exactly where a local `.env` lives. Where git IS available the same
    assertions run through ``git check-ignore`` as well, so this matcher can
    never quietly become the only authority.
    """
    rules: list[tuple[re.Pattern[str], bool]] = []
    for raw in text.splitlines():
        line = raw.rstrip()
        if not line or line.startswith("#") or line.startswith("\\!"):
            continue
        negated = line.startswith("!")
        if negated:
            line = line[1:]
        stripped = line.rstrip("/")
        rules.append(
            (
                _glob_to_regex(
                    stripped,
                    anchored=stripped.startswith("/") or "/" in stripped,
                ),
                negated,
            )
        )
    # A directory that is ignored ignores everything under it, so each ancestor
    # of the path is consulted too. Later rules win, as in git.
    candidates = [relative]
    parts = relative.split("/")
    for depth in range(1, len(parts)):
        candidates.append("/".join(parts[:depth]))
    ignored = False
    for candidate in candidates:
        for regex, negated in rules:
            if regex.match(candidate):
                ignored = not negated
    return ignored


def test_gitignore_covers_secret_files_and_not_docs() -> None:
    """``cp .env .env.bak`` before a rotation must not become a commit.

    Asserted twice where possible: once against the patterns themselves (no git
    needed, so the guard is never skipped) and, when a checkout is available,
    once through ``git check-ignore`` so the local matcher can never be the only
    authority.
    """
    text = (_ROOT / ".gitignore").read_text(encoding="utf-8")

    def ignored(relative: str) -> bool:
        return _gitignore_decides(text, relative)

    assert ignored(".env")
    assert ignored(".env.local")
    assert ignored(".env.bak")
    assert not ignored(".env.example"), "the template is tracked on purpose"
    # An unanchored `index.html` pattern would also swallow GitHub Pages docs.
    assert not ignored("docs/index.html")
    # The generated tree and the tool scratch dirs stay out as well.
    assert ignored("build/lib/src/main.py")
    assert ignored("vpnparser-e2e-abc/subscription.txt")
    assert not ignored("tools/chk_run.py")

    git = shutil.which("git")
    if git is None or not (_ROOT / ".git").exists():
        return
    for relative, expected in (
        (".env", True),
        (".env.local", True),
        (".env.bak", True),
        (".env.example", False),
        ("docs/index.html", False),
        ("build/lib/src/main.py", True),
        ("vpnparser-e2e-abc/subscription.txt", True),
        ("tools/chk_run.py", False),
    ):
        result = subprocess.run(
            [git, "check-ignore", "-q", "--no-index", relative],
            cwd=_ROOT,
            capture_output=True,
            check=False,
        )
        assert result.returncode in (0, 1), result.stderr.decode(errors="replace")
        assert (result.returncode == 0) is expected, (
            f"git disagrees with the pattern matcher about {relative}"
        )


# ---------------------------------------------------------------------------
# documentation vs. configuration
# ---------------------------------------------------------------------------

#: (settings section, key) pairs whose default the README quotes verbatim.
_DOCUMENTED_SETTINGS = [
    ("sources", "max_concurrent_fetches"),
    ("validator", "allowed_countries"),
    ("validator", "whitelist_ru_ratio"),
    ("validator", "max_configs_to_validate"),
    ("validator", "tcp_enabled"),
    ("validator", "tls_enabled"),
    ("validator", "xray_enabled"),
    ("validator", "proxy_attempts_per_config"),
    ("validator", "tls_proxy_attempts_per_config"),
    ("validator", "xray_concurrency"),
    ("validator", "xray_required"),
    ("validator", "xray_stage_budget_minutes"),
    ("validator", "xray_per_config_timeout_seconds"),
    # These were dropped from the README table by accident and nothing caught
    # it, so the L3 knobs are pinned here individually.
    ("validator", "xray_min_probe_successes"),
    ("validator", "xray_timeout_seconds"),
    ("validator", "xray_attempts_per_config"),
    ("validator", "xray_min_attempt_successes"),
    ("validator", "xray_proxy_probe_count"),
    ("validator", "xray_probe_via_proxies"),
    ("validator", "singbox_timeout_seconds"),
    ("validator", "verification_ttl_minutes"),
    ("validator", "xray_require_distinct_outbound_ip"),
    ("validator", "min_alive_to_filter"),
    ("validator", "fail_open_on_low_alive"),
    ("validator", "geoip_enabled"),
    ("validator", "geoip_requests_per_minute"),
    ("validator", "geoip_max_lookups"),
    ("aggregator", "max_configs_in_output"),
    ("aggregator", "max_per_country"),
    ("publisher", "output_file"),
    ("publisher", "location_output_limit"),
    ("quality", "health_history_enabled"),
    ("quality", "health_history_retention_days"),
    ("quality", "health_history_max_records"),
    ("quality", "min_consecutive_passes"),
    ("quality", "stability_min_alive"),
    ("llm", "enabled"),
    ("llm", "max_calls_per_run"),
]


@pytest.mark.parametrize(("section", "key"), _DOCUMENTED_SETTINGS)
def test_readme_settings_table_matches_settings_yaml(
    readme: str,
    settings: dict[str, Any],
    section: str,
    key: str,
) -> None:
    """A documented default that no longer matches the file is a support trap.

    Operators size their expectations from this table (how many configs land in
    a subscription, how many per country), so a stale value reads as a bug in
    the pipeline.
    """
    row = _md_table_row(readme, key)
    assert row is not None, f"README does not document {section}.{key}"
    _keys, defaults = row
    actual = settings[section][key]
    expected = str(actual).lower() if isinstance(actual, bool) else str(actual)
    assert expected in defaults, (
        f"README documents {defaults} for {section}.{key}, settings.yaml has {expected}"
    )


def test_changelog_unreleased_has_no_duplicate_sections() -> None:
    """A repeated `### Fixed` under one release heading splits the notes and
    hides half of them from a reader skimming for a fixed bug. Nothing caught
    it: two `### Fixed` sections (plus a non-standard `### Fixed: reverted`)
    had accumulated under `[Unreleased]`.

    Only the topmost release is checked: older releases may legitimately group
    fixes under themed sub-headings.
    """
    changelog = (_ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    lines = changelog.splitlines()
    start = next(i for i, line in enumerate(lines) if line.startswith("## ["))
    end = next(
        (i for i, line in enumerate(lines) if i > start and line.startswith("## [")),
        len(lines),
    )
    headings = [
        line.strip() for line in lines[start + 1 : end] if line.startswith("### ")
    ]
    assert headings, "the newest release section documents no subsections"
    duplicates = sorted({h for h in headings if headings.count(h) > 1})
    assert not duplicates, f"duplicate subsections under {lines[start]}: {duplicates}"
    # Keep the changelog machine-readable for release tooling.
    for heading in headings:
        name = heading.removeprefix("### ").split(" ")[0]
        assert name in {
            "Fixed",
            "Changed",
            "Added",
            "Removed",
            "Security",
            "Documentation",
        }, f"non-standard changelog subsection: {heading}"


def test_readme_documents_every_configured_source_type(readme: str) -> None:
    """``url-list`` fetches third-party URLs; it must not be an undocumented mode."""
    sources = json.loads((_ROOT / "config/sources.json").read_text(encoding="utf-8"))
    types = {str(entry["type"]) for entry in sources["sources"]}
    assert types, "no sources configured"
    for stype in types:
        assert f"`{stype}`" in readme, f"README does not describe source type {stype}"


def test_readme_documents_xray_executable(readme: str) -> None:
    """Without the binary a fail-closed run silently publishes nothing."""
    env_example = (_ROOT / ".env.example").read_text(encoding="utf-8")
    assert "XRAY_EXECUTABLE" in env_example
    assert "XRAY_EXECUTABLE" in readme


def _configured_upstreams() -> dict[str, list[bool]]:
    """Map ``owner/repo`` -> per-source ``enabled`` flags from sources.json."""
    sources = json.loads((_ROOT / "config/sources.json").read_text(encoding="utf-8"))
    found: dict[str, list[bool]] = {}
    for entry in sources["sources"]:
        for url in entry.get("urls") or ([entry["url"]] if entry.get("url") else []):
            match = re.search(
                r"(?:githubusercontent\.com/|cdn\.jsdelivr\.net/gh/)"
                r"([^/]+)/([^/@]+)@",
                str(url),
            )
            if match is None:
                continue
            repo = f"{match.group(1)}/{match.group(2)}"
            found.setdefault(repo, []).append(bool(entry.get("enabled", True)))
    assert found, "no GitHub upstreams parsed out of config/sources.json"
    return found


def test_readme_upstream_names_match_the_configured_sources(readme: str) -> None:
    """A stale upstream name sends an operator to a repository we do not use.

    The list used to name ``flaafix/flaafix.github.io`` and
    ``blastvpn/blastvpn-config`` while ``config/sources.json`` fetched
    ``flaafix/AetrisVPN-white-list-lite`` and ``BlastVPN/FreeVPN`` -- both
    plausible-looking names for repos that are not in the configuration, and
    neither of the two real ones mentioned anywhere. The check is scoped to the
    "Included upstreams" section so unrelated prose (issue trackers, mirrors) is
    not swept in.
    """
    section = readme.split("### Included upstreams", 1)
    assert len(section) == 2, "README has no 'Included upstreams' section"
    body = section[1].split("\n## ", 1)[0]
    # `bl.txt`/`mix.txt` are the pool's source file names, not upstreams.
    for repo, flags in _configured_upstreams().items():
        if not any(flags):
            continue  # disabled sources are named as a group, not individually
        assert repo in body, (
            f"active upstream {repo} is configured but not named in the README "
            "upstream list"
        )
    # The two names that were never in sources.json must be gone.
    for stale in ("flaafix/flaafix.github.io", "blastvpn/blastvpn-config"):
        assert stale not in body, (
            f"README names {stale}, which config/sources.json does not fetch"
        )


def test_llm_provider_is_documented_consistently(
    readme: str,
    settings: dict[str, Any],
) -> None:
    """One key, one provider: a mismatched vendor 401s on every source."""
    provider = str(settings["llm"]["provider"]).lower()
    env_example = (_ROOT / ".env.example").read_text(encoding="utf-8").lower()
    assert provider in env_example, f".env.example does not name {provider}"
    assert provider in readme.lower()
    rivals = {"gemini", "groq", "openrouter", "yandex", "openai"} - {provider}
    named = sorted(rival for rival in rivals if rival in env_example)
    assert not named, f".env.example also names {named} for the same key"


def test_readme_workflow_triggers_match_the_workflow(
    readme: str,
    update_workflow: dict[str, Any],
) -> None:
    """update.yml has no push trigger, and ci.yml must not be invisible."""
    # yaml parses a bare `on:` key as True, hence the lookup by either name.
    triggers = update_workflow.get("on") or update_workflow[True]
    assert "push" not in triggers
    assert set(triggers) == {"schedule", "workflow_dispatch"}
    assert "ci.yml" in readme, "the workflow that gates pull requests is undocumented"
    assert "windows-latest" in readme, "the matrix platform is worth knowing"


def test_operations_runbook_documents_exit_codes(operations: str) -> None:
    """The CI error message points here; exit 3 must be actionable."""
    assert "## Exit codes" in operations
    for code in ("0", "1", "2", "3", "130"):
        assert f"| `{code}` |" in operations, f"exit code {code} is undocumented"
    assert "stale" in operations.lower()


def test_operations_runbook_says_a_failed_publish_is_still_announced(
    operations: str,
    update_workflow: dict[str, Any],
) -> None:
    """The exit-3 section must describe the notification that is actually sent.

    It said the Telegram step was skipped, "so no success notification goes
    out". The notify step runs on ``always()`` for exit 0 **and** exit 3, keyed
    on the run summary rather than on ``published`` — so a stale publish is
    announced, with the failure in the headline. A runbook that says the alert
    does not go out is worse than no runbook: an operator waiting for a message
    that was sent, reading it as a success, is the failure mode the summary
    headline was added to prevent.
    """
    notify = _named_step(update_workflow, "Telegram notify")
    condition = str(notify.get("if", ""))
    assert "steps.pipeline.outputs.exit_code == '3'" in condition

    section = operations.split("### Exit 3", 1)
    assert len(section) == 2, "the runbook has no '### Exit 3' section"
    body = section[1].split("\n## ", 1)[0]
    normalized = " ".join(body.replace("*", "").split()).lower()

    # The correction, stated positively...
    assert "notification after exit `3`" in normalized
    assert "both credentials are configured" in normalized
    assert "run-summary.json" in body
    assert "publish.published" in body
    assert "publish.failed_paths" in body
    # ...and the old claim must be gone, in every spelling it could hide in.
    for stale in (
        'no "success" notification goes out',
        "no success notification goes out",
        "telegram is not sent",
        "not sent on exit 3",
    ):
        assert stale not in normalized, f"the runbook still claims: {stale!r}"


def test_operations_runbook_uses_real_run_summary_fields(operations: str) -> None:
    """``configs_count`` never existed in run-summary.json."""
    assert "configs_count" not in operations
    assert ".outputs.combined.count" in operations


def test_operations_runbook_rollback_covers_every_commit(operations: str) -> None:
    """Both the batch and any final summary commit belong to the rollback."""
    section = operations.split("## Rolling back a bad publish", 1)[1].split("\n## ", 1)[
        0
    ]
    normalized = " ".join(section.split()).lower()
    assert "single git data api batch" in normalized
    assert "second commit" in normalized
    assert "finalize run summary" in normalized
    assert "git revert --no-commit <oldest-bad>^..<newest-bad>" in normalized


def test_security_policy_does_not_plan_finished_work(
    ci_workflow: dict[str, Any],
) -> None:
    """Shipped mitigations must move out of "Planned Hardening".

    An auditor reading the policy would otherwise treat checksum verification
    and secret scanning as future work.
    """
    text = (_ROOT / "SECURITY.md").read_text(encoding="utf-8")
    mitigations, _, planned = text.partition("## Planned Hardening")
    rendered = yaml.safe_dump(ci_workflow)
    assert "trufflehog" in rendered
    assert (_ROOT / ".github/xray.sha256").is_file()
    assert "secret scanning" not in planned.lower()
    assert "checksum" not in planned.lower()
    assert "xray.sha256" in mitigations
    assert "trufflehog" in mitigations.lower()
    # Round-1 hardening that is live in src/ but was missing from the policy.
    assert "redirect" in mitigations.lower()
    assert "check_hostnames" in mitigations


# ---------------------------------------------------------------------------
# config/settings.yaml
# ---------------------------------------------------------------------------


def test_source_budget_defaults_are_bounded(settings: dict[str, Any]) -> None:
    sources = settings["sources"]
    assert 0 < sources["max_bytes_per_source"] <= sources["max_bytes_per_run"]
    assert 0 < sources["max_links_per_source"] <= sources["max_links_per_run"]
    assert 0 < sources["max_files_per_source"] <= sources["max_files_per_run"]
    assert 0 < sources["max_link_chars"] <= sources["max_total_link_bytes"]
    assert 0 < sources["max_total_links"] <= sources["max_links_per_run"]


def test_every_setting_is_read_by_src(
    settings: dict[str, Any],
    source_list_types: set[str],
) -> None:
    """A key nothing looks up is a knob that silently does nothing.

    ``sources.cache_ttl_minutes`` advertised a source cache that was never
    implemented, ``publisher.mode`` a second publish target, and
    ``proxy_pool.health.refresh_if_below_min`` a re-fetch that existed only as
    an entry in a defaults dict.  Operators tune such keys and observe no
    change, which reads as a broken pipeline rather than a stale file.
    """
    sources_text = "\n".join(
        path.read_text(encoding="utf-8") for path in (_ROOT / "src").rglob("*.py")
    )
    dead: list[str] = []
    for path in _setting_paths(settings):
        key = path[-1]
        # Maps keyed by list type carry data, not identifiers code looks up.
        if key in source_list_types:
            continue
        if not re.search(rf"""(?:get\(|\[)\s*["']{re.escape(key)}["']""", sources_text):
            dead.append(".".join(path))
    assert not dead, f"settings.yaml declares keys no code reads: {dead}"


def test_per_list_overrides_do_not_shadow_the_default(
    settings: dict[str, Any],
    source_list_types: set[str],
) -> None:
    """A default that every configured list overrides is an unreachable number.

    ``tcp_max_alive: 150`` sat above ``tcp_max_alive_by_list: {blacklist: 0,
    whitelist: 0}``.  The liveness stage takes the per-list value whenever it is
    not ``None``, so early TCP stop was off for every real list while the file
    still advertised a 150-alive limit.
    """
    validator = settings["validator"]
    for name, overrides in validator.items():
        if not name.endswith("_by_list") or not isinstance(overrides, dict):
            continue
        base_key = name.removesuffix("_by_list")
        assert base_key in validator, f"{name} overrides a missing {base_key}"
        values = [overrides[t] for t in sorted(source_list_types) if t in overrides]
        if len(values) != len(source_list_types):
            continue  # some list still runs on the top-level default
        if any(value != values[0] for value in values[1:]):
            continue  # the lists differ, so no single value shadows the default
        assert validator[base_key] == values[0], (
            f"validator.{base_key} = {validator[base_key]!r} never applies: "
            f"every configured list pins {name} to {values[0]!r}"
        )


def test_update_workflow_uses_the_dev_lockfile(update_workflow: dict[str, Any]) -> None:
    """The hourly publish job installs from the pinned lock, not fresh [dev].

    A new ruff minor or a fresh advisory in any transitive dep would
    otherwise silently change what an hourly run executes. ci.yml keeps
    fresh [dev] resolution on purpose: it is where new versions get
    exercised before the lock is regenerated.
    """
    install = _named_step(update_workflow, "Install dependencies")
    script = str(install["run"])
    assert "requirements-dev.lock" in script, (
        "update.yml must install from requirements-dev.lock"
    )
    assert "--no-deps" in script, (
        "the -e . install must not re-resolve deps on top of the lock"
    )


def test_dev_lockfile_covers_the_runtime_and_dev_deps(
    pyproject: dict[str, Any],
) -> None:
    """Every [project] dependency and dev tool must appear in the lock."""
    lock = (_ROOT / "requirements-dev.lock").read_text(encoding="utf-8")
    # pip freeze emits underscore spellings (pre_commit); dependency names
    # in pyproject use dashes — normalise both sides.
    lock_names = set(_locked_versions(lock))

    def _dist_name(spec: str) -> str:
        # Strip extras (python-socks[asyncio]), version bounds and markers.
        base = re.split(r"[<>=!~\[;\s]", spec, maxsplit=1)[0].strip()
        return base.lower().replace("_", "-")

    expected = {_dist_name(s) for s in pyproject["project"]["dependencies"]}
    expected.update(
        _dist_name(s) for s in pyproject["project"]["optional-dependencies"]["dev"]
    )
    assert expected, "pyproject declares no dependencies"
    for dep in sorted(expected):
        assert dep in lock_names, f"requirements-dev.lock misses {dep}"


def _version_parts(raw: str) -> tuple[int, ...]:
    """Parse a version into comparable numeric components.

    Pre-releases and local labels sort below the plain release, which is the
    comparison pip performs, so ``1.0rc1 < 1.0``.
    """
    core = raw.split("+", 1)[0]
    pre = ""
    if "-" in core:
        core, _, pre = core.partition("-")
    parts: list[int] = []
    for chunk in re.split(r"[.]", core):
        digits = ""
        for ch in chunk:
            if not ch.isdigit():
                break
            digits += ch
        if not digits:
            break
        parts.append(int(digits))
    if pre:
        # 0 sorts before every release component, so any pre-release is < core.
        parts.append(0)
    return tuple(parts)


def _locked_versions(lock: str) -> dict[str, str]:
    """Return ``{normalised name: pinned version}`` for a pip-compile lock."""
    pinned: dict[str, str] = {}
    for line in lock.splitlines():
        if line.startswith("#") or "==" not in line:
            continue
        name = re.split(r"[\[\s;=]", line, maxsplit=1)[0].strip().lower()
        pinned[name.replace("_", "-")] = line.split("==", 1)[1].split()[0].strip()
    return pinned


def test_locked_versions_satisfy_the_declared_lower_bounds(
    pyproject: dict[str, Any],
) -> None:
    """A bumped ``pyproject.toml`` bound must arrive with a regenerated lock.

    Dependabot's pip ecosystem edits ``pyproject.toml`` and cannot regenerate
    ``requirements-dev.lock``: ``.lock`` is not a manifest it knows, and a
    ``commands:`` entry asking it to run pip-compile is rejected as an unknown
    command (it fails the whole update run, so it is not an option either).
    The result is that every dependabot PR leaves CI installing the OLD pinned
    versions, and the new floor is never actually exercised anywhere — including
    the CI job meant to be "where new versions get tried before the lock is
    regenerated" (see :func:`test_update_workflow_uses_the_dev_lockfile`).

    This test is the guard that closes the hole: the lock must satisfy every
    ``>=`` floor declared in ``pyproject.toml``, so a bound bump without a
    ``make lock`` run turns the test job red and the change cannot land.
    ``0``/absent floors and unbounded specs are unaffected, and an upper-only
    pin is not this check's business.
    """
    lock = (_ROOT / "requirements-dev.lock").read_text(encoding="utf-8")
    stale = _stale_lock_entries(pyproject, lock)
    assert not stale, "pyproject moved ahead of the hash lock:\n" + "\n".join(stale)


def _stale_lock_entries(
    pyproject: dict[str, Any],
    lock: str,
) -> list[str]:
    """Floors in ``pyproject`` the pinned versions in ``lock`` do not meet.

    Split out of the guard above so the guard can be *tested*: a check that is
    only ever exercised by the tree passing is a check nobody has ever seen
    fail. :func:`test_a_bumped_floor_without_a_lock_refresh_is_caught` drives
    this same function with the shape a dependabot PR produces.
    """
    pinned = _locked_versions(lock)
    specs = list(pyproject["project"]["dependencies"])
    specs += list(pyproject["project"]["optional-dependencies"]["dev"])

    stale: list[str] = []
    for spec in specs:
        name = re.split(r"[<>=!~\[;\s]", str(spec), maxsplit=1)[0].strip()
        name = name.lower().replace("_", "-")
        bound = re.search(r">=\s*([0-9][^\s,;\]]*)", str(spec))
        if bound is None:
            continue
        version = pinned.get(name)
        assert version is not None, f"{name} is declared in pyproject but not pinned"
        if _version_parts(version) < _version_parts(bound.group(1)):
            stale.append(
                f"{name}: pyproject requires >={bound.group(1)}, "
                f"requirements-dev.lock pins {version} — run `make lock`"
            )
    return stale


def test_a_bumped_floor_without_a_lock_refresh_is_caught() -> None:
    """Simulate the dependabot PR this guard exists to stop.

    Dependabot raises a ``>=`` floor in ``pyproject.toml`` and cannot rebuild
    the lock. If this test cannot make the guard fail on that shape, the guard
    is decorative: the real tree has always satisfied it, so nothing has ever
    observed it rejecting anything.
    """
    pyproject = tomllib.loads((_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    lock = (_ROOT / "requirements-dev.lock").read_text(encoding="utf-8")
    assert not _stale_lock_entries(pyproject, lock), (
        "the shipped tree must satisfy its own floors for this simulation to mean "
        "anything"
    )

    bumped = copy.deepcopy(pyproject)
    dev = bumped["project"]["optional-dependencies"]["dev"]
    pinned = _locked_versions(lock)
    for index, spec in enumerate(dev):
        name, _, bound = str(spec).partition(">=")
        if name.strip().lower() != "ruff" or not _version_parts(bound):
            continue
        # One minor ABOVE the version the lock pins — which is what a
        # dependabot floor bump looks like when nobody ran `make lock`, and is
        # deliberately computed from the lock rather than from the shipped
        # floor so this simulation keeps its meaning as the lock moves.
        pinned_parts = _version_parts(pinned["ruff"])
        dev[index] = f"{name}>={pinned_parts[0]}.{pinned_parts[1] + 1}"
        break
    else:  # pragma: no cover - ruff is a declared dev dependency
        raise AssertionError("no ruff floor to bump")

    stale = _stale_lock_entries(bumped, lock)
    assert stale, "a bumped floor with an unrefreshed lock must be reported"
    assert "make lock" in stale[0], (
        f"the report has to name the exact command that fixes it: {stale[0]}"
    )
    # The floor the lock does meet must not be reported, or the guard would
    # reject every PR.
    for entry in stale:
        name = entry.split(":", 1)[0]
        assert name.lower().replace("_", "-") in pinned


def test_lock_refresh_workflow_is_safe_and_reproducible() -> None:
    """The lock gap is closed by automation, and the automation is safe.

    Dependabot cannot rebuild the lock, so the ``>=`` bump it lands is otherwise
    never exercised. The fix has three requirements that are easy to state and
    easy to lose in a later edit, so they are pinned here:

    * it runs the ONE command a human would (``make lock``), so the CI guard's
      error message and the job cannot drift apart;
    * it verifies the result with ``--require-hashes`` instead of trusting that
      pip-compile wrote hashes;
    * it adds no new trust: only the action pins ci.yml already uses, the
      built-in ``GITHUB_TOKEN`` (no PAT, no secret), and a push that is a plain
      fast-forward of its own branch (no ``--force``).
    """
    workflow = yaml.safe_load(
        (_ROOT / ".github/workflows/lock.yml").read_text(encoding="utf-8")
    )
    assert isinstance(workflow, dict)
    triggers = workflow.get("on") or workflow[True]
    # Schedule + manual only: a push/PR trigger would let a dependabot branch
    # run the job on every commit and open PRs at dependabot's cadence.
    assert set(triggers) == {"schedule", "workflow_dispatch"}

    ci_workflow = yaml.safe_load(
        (_ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    )
    ci_pins = {
        str(step["uses"])
        for job in ci_workflow["jobs"].values()
        for step in job["steps"]
        if step.get("uses")
    }
    raw = (_ROOT / ".github/workflows/lock.yml").read_text(encoding="utf-8")
    for job_name, job in workflow["jobs"].items():
        assert isinstance(job.get("timeout-minutes"), int), (
            f"lock job {job_name} has no timeout-minutes"
        )
        steps = job["steps"]
        for step in steps:
            uses = step.get("uses")
            if uses:
                # SHA-pinned (40 hex), and nothing ci.yml does not already run.
                assert re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", str(uses)), (
                    f"{uses} is not SHA-pinned"
                )
                assert str(uses) in ci_pins, (
                    f"lock.yml introduces a new action ({uses}); reuse a pin "
                    "ci.yml already trusts"
                )
        scripts = "\n".join(str(step.get("run", "")) for step in steps)
        # The reproducible command, not a re-spelled variant of it.
        assert "make lock" in scripts, (
            "the job must run `make lock`, the command the CI guard names"
        )
        assert "piptools compile" not in scripts, (
            "the resolver flags live in the Makefile only; a second copy here "
            "would drift from it"
        )
        assert "--require-hashes" in scripts, (
            "the regenerated lock must be verified with --require-hashes"
        )
        assert "--dry-run" in scripts, (
            "verifying the lock needs a dry run: installing it proves nothing "
            "that the CI jobs do not already install"
        )
        # No secret, no PAT, no force push, no token in the log. Comments are
        # stripped first: the recipe explains WHY there is no --force, and
        # matching that sentence would make the guard unsatisfiable.
        code = "\n".join(
            line for line in scripts.splitlines() if not line.strip().startswith("#")
        )
        assert "secrets." not in yaml.safe_dump(job), (
            f"lock job {job_name} reads a repository secret; the built-in token "
            "is enough and a PAT would have to be rotated by a human"
        )
        assert "--force" not in code, (
            "the job pushes to its own long-lived branch and must not rewrite it"
        )
        assert "git rebase" in code, (
            "the bot's branch is advanced by replaying the new commit on top of "
            "it, which is what keeps the push a fast-forward"
        )
        assert "GH_TOKEN: ${{ github.token }}" in raw, (
            "gh must be authenticated with the built-in token"
        )
        assert "GITHUB_TOKEN" not in code, (
            "the token must reach gh through the environment, never be expanded "
            "into a run script where it would land in the log"
        )
        # Least privilege: the job writes a branch and a PR, nothing else.
        assert job["permissions"] == {
            "contents": "write",
            "pull-requests": "write",
        }
    # The workflow-level default must stay read-only, so a job added later
    # cannot inherit write access by accident.
    assert workflow["permissions"] == {"contents": "read"}


def test_lock_refresh_checks_out_and_targets_the_repository_default_branch() -> None:
    """A manual dispatch on another ref still refreshes the default branch."""
    workflow = yaml.safe_load(
        (_ROOT / ".github/workflows/lock.yml").read_text(encoding="utf-8")
    )
    default_branch = "${{ github.event.repository.default_branch }}"
    checkout = _named_step(workflow, "Checkout")
    assert checkout["with"]["ref"] == f"refs/heads/{default_branch}"

    pr_step = _named_step(workflow, "Open or update the lock PR")
    assert pr_step["env"]["DEFAULT_BRANCH"] == default_branch
    for verb in ("create", "edit"):
        command = next(
            line.strip()
            for line in pr_step["run"].splitlines()
            if line.strip().startswith(f"gh pr {verb} ")
        )
        assert '--base "$DEFAULT_BRANCH"' in command


def test_lock_refresh_never_prints_its_credential() -> None:
    """No step may echo, interpolate or write the token it authenticates with.

    A `run:` block that expands ``${{ github.token }}`` prints it in the job
    log, which is world-readable to anyone who can read the run. The token is
    only ever passed to ``gh`` through an ``env:`` mapping.
    """
    workflow = yaml.safe_load(
        (_ROOT / ".github/workflows/lock.yml").read_text(encoding="utf-8")
    )
    for job in workflow["jobs"].values():
        for step in job["steps"]:
            run = str(step.get("run", ""))
            assert "github.token" not in run, (
                f"step {step.get('name')!r} expands the token inside a run script"
            )
            assert "secrets." not in run
            for line in run.splitlines():
                stripped = line.strip()
                if stripped.startswith("echo ") and (
                    "TOKEN" in stripped or "token" in stripped
                ):
                    raise AssertionError(f"a step echoes its credential: {stripped}")
            for name, value in (step.get("env") or {}).items():
                assert "github.token" in str(value) or "secrets." not in str(value), (
                    f"env {name} carries an unexpected credential source: {value}"
                )


def _lock_git_auth_gaps(workflow: dict[str, Any]) -> list[str]:
    """Ways the lock job can reach the remote without authenticating.

    The checkout runs with ``persist-credentials: false``, which is the right
    default but leaves the raw ``git fetch``/``git push`` of the branch update
    with no credential at all: gh was authenticated through the environment and
    every git call reached github.com anonymously. The push then failed on a
    public repository and was reported as "nothing to do" on a private one, so
    the automation silently never opened a PR.

    Split out of the guard below so the guard is *testable*: the shipped tree
    has always satisfied it, so nothing has ever watched it reject the dead
    arrangement it exists to catch.
    """
    gaps: list[str] = []
    for job_name, job in workflow.get("jobs", {}).items():
        steps = job.get("steps", [])
        checkouts = [
            step for step in steps if "actions/checkout" in str(step.get("uses", ""))
        ]
        if not checkouts:
            continue
        if not all(
            (step.get("with") or {}).get("persist-credentials") is False
            for step in checkouts
        ):
            gaps.append(
                f"{job_name}: the checkout persists credentials, so the raw git "
                "calls would be authenticated by the leftover config — pin "
                "persist-credentials: false and authenticate git explicitly"
            )
        # The credential helper is the only arrangement accepted here: it is
        # scoped to github.com, reads the token from the environment, and never
        # writes one into a URL, a file or the log.
        auth_steps = [
            step
            for step in steps
            if "gh auth setup-git" in str(step.get("run", ""))
            or "credential.helper" in str(step.get("run", ""))
        ]
        if not auth_steps:
            gaps.append(
                f"{job_name}: git fetch/push run with persist-credentials:false "
                "and no credential helper, so they are anonymous"
            )
        else:
            for step in auth_steps:
                env = yaml.safe_dump(step.get("env") or {})
                if "github.token" not in env and "GH_TOKEN" not in env:
                    gaps.append(
                        f"{job_name}: the git authentication step gets no token "
                        "through the environment"
                    )
        auth_index = min(
            (index for index, step in enumerate(steps) if step in auth_steps),
            default=len(steps),
        )
        # ...and it has to be in force before anything touches the remote.
        for index, step in enumerate(steps):
            script = str(step.get("run", ""))
            if not re.search(r"git\s+(push|fetch|pull|rebase|clone)", script):
                continue
            if index < auth_index:
                gaps.append(
                    f"{job_name}: {step.get('name')!r} runs a git remote call "
                    "before git is authenticated"
                )
    return gaps


def test_lock_refresh_authenticates_git_explicitly() -> None:
    """Every raw git call in lock.yml is authenticated, and the guard bites.

    A push with no credential is not a slow failure, it is a silent one: the
    job reaches ``git push``, the push is refused, and the workflow that exists
    to keep ``requirements-dev.lock`` in step with ``pyproject.toml`` reports
    success for weeks. The token is the built-in one through ``gh auth
    setup-git`` — no PAT, no ``http.extraheader``, no force push.
    """
    workflow = yaml.safe_load(
        (_ROOT / ".github/workflows/lock.yml").read_text(encoding="utf-8")
    )
    assert isinstance(workflow, dict)
    assert not _lock_git_auth_gaps(workflow)

    job = workflow["jobs"]["refresh"]
    auth = next(
        step for step in job["steps"] if "gh auth setup-git" in str(step.get("run", ""))
    )
    assert "GH_TOKEN: ${{ github.token }}" in yaml.safe_dump(auth.get("env"))
    # The arrangement this replaced: gh authenticated, git not.
    assert "persist-credentials: false" in yaml.safe_dump(job)
    rendered = yaml.safe_dump(job)
    assert "http.https://github.com/.extraheader" not in rendered, (
        "an extraheader would put the token in every git argv and in the log"
    )


def test_the_dead_lock_auth_arrangement_is_detected() -> None:
    """Remove the authentication step and the guard must report it.

    The real workflow has satisfied this check since it was written, so without
    this the guard would be decorative: nothing has ever watched it reject the
    arrangement it exists to catch.
    """
    import copy as _copy

    workflow = yaml.safe_load(
        (_ROOT / ".github/workflows/lock.yml").read_text(encoding="utf-8")
    )
    assert not _lock_git_auth_gaps(workflow), "the shipped tree must pass first"

    stripped = _copy.deepcopy(workflow)
    steps = stripped["jobs"]["refresh"]["steps"]
    steps[:] = [
        step for step in steps if "gh auth setup-git" not in str(step.get("run", ""))
    ]
    gaps = _lock_git_auth_gaps(stripped)
    assert gaps, "an unauthenticated push must be reported"
    assert any("no credential helper" in gap for gap in gaps)
    assert any("before git is authenticated" in gap for gap in gaps)

    # ...and the step must come before the push, not after it.
    reordered = _copy.deepcopy(workflow)
    reordered["jobs"]["refresh"]["steps"].reverse()
    assert any(
        "before git is authenticated" in gap for gap in _lock_git_auth_gaps(reordered)
    )


def test_lockfile_is_hash_pinned(pyproject: dict[str, Any]) -> None:
    """Every resolved entry carries a hash — that is what the lock is for.

    pip-compile writes one logical requirement per entry with ``\\``-continued
    ``--hash=`` lines, so the entries have to be reassembled before checking.
    """
    lock = (_ROOT / "requirements-dev.lock").read_text(encoding="utf-8")
    entries: list[str] = []
    current: list[str] = []
    for raw in lock.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            # Includes the indented `# via ...` provenance comments.
            continue
        if line.endswith("\\"):
            current.append(line[:-1].strip())
            continue
        current.append(line)
        entries.append(" ".join(current))
        current = []
    assert not current, f"the lock ends with a dangling continuation: {current}"
    resolved = [entry for entry in entries if "==" in entry]
    assert resolved, "the lock resolves nothing"
    unhashed = [entry for entry in resolved if "--hash=sha256:" not in entry]
    assert not unhashed, f"lock entries without a sha256: {unhashed[:3]}"


def test_dependabot_cannot_regenerate_the_lock_and_does_not_pretend_to() -> None:
    """Document the gap instead of adding a command that would fail the run.

    Dependabot has no pip manifest for ``requirements-dev.lock``. A
    ``commands:`` entry with a pip-compile invocation is rejected as an unknown
    command and fails the entire update job, so the fix is the CI guard above
    plus the comment in ``.github/dependabot.yml`` — not a fake automation.
    """
    dependabot = yaml.safe_load(
        (_ROOT / ".github/dependabot.yml").read_text(encoding="utf-8")
    )
    ecosystems = {entry["package-ecosystem"]: entry for entry in dependabot["updates"]}
    assert "pip" in ecosystems, "pip dependency updates are no longer scheduled"
    pip_entry = ecosystems["pip"]
    assert pip_entry["directory"] == "/"
    # `ignore` would pin a dependency and silently stop the SHA-pinned actions
    # and hash-locked deps from being updated.
    assert not pip_entry.get("ignore"), (
        "an ignore list would freeze the very pins SECURITY.md relies on"
    )
    assert not pip_entry.get("commands"), (
        "dependabot cannot run pip-compile; a commands entry is rejected as an "
        "unknown command and fails the whole update run"
    )
    for entry in dependabot["updates"]:
        assert "commands" not in entry

    text = (_ROOT / ".github/dependabot.yml").read_text(encoding="utf-8")
    assert "make lock" in text, (
        "dependabot.yml must point at the regeneration command in a comment"
    )


def test_tools_modules_compile_and_import_without_network() -> None:
    """Every module under ``tools/`` must at least be runnable from a clone.

    ``chk_agg.py`` used to live in the workspace root above the checkout with no
    ``sys.path`` bootstrap, so it died with ``ModuleNotFoundError: src`` on
    every machine that had not already done an editable install. Nothing ran it
    in CI, so nothing noticed. This compiles each module and imports it with
    the repository root on ``sys.path``, with the network guard in place, so a
    missing bootstrap, a syntax error or an import-time side effect fails here
    instead of at the next manual run.
    """
    import importlib.util
    import socket

    tool_modules = sorted((_ROOT / "tools").glob("*.py"))
    assert tool_modules, "no modules under tools/"
    # `_*.py` are the shared harness modules: they are imported BY the entry
    # points, not run, and they bootstrap the paths they need themselves.
    entry_points = [p for p in tool_modules if not p.name.startswith("_")]
    # The deploy script and its logic module live under tools/ too; they are
    # exercised by tests/test_deploy_script.py, which needs PowerShell.
    ps_only = {"chk_run.py", "chk_xray.py", "chk_tuic.py"}
    assert {p.name for p in entry_points} >= {"chk_agg.py", "e2e_run.py"}, (
        "the import smoke must cover the functional proofs, not just compile them"
    )

    for path in tool_modules:
        source = path.read_text(encoding="utf-8")
        compile(source, str(path), "exec")
        if path.name in ps_only or path.name.startswith("_"):
            continue
        assert "sys.path.insert" in source, (
            f"tools/{path.name} has no sys.path bootstrap, so `python "
            f"tools/{path.name}` cannot import src from a fresh clone"
        )

    # Import under a network guard: a tool that resolves DNS at import time is
    # as broken in CI as one that cannot import.
    real_getaddrinfo = socket.getaddrinfo
    socket.getaddrinfo = lambda *a, **k: pytest.fail(  # type: ignore[assignment]
        f"tools/{entry_points[0].name} resolved DNS at import time"
    )
    try:
        for path in tool_modules:
            spec = importlib.util.spec_from_file_location(
                f"_tools_smoke_{path.stem}",
                path,
            )
            assert spec is not None and spec.loader is not None
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
    finally:
        socket.getaddrinfo = real_getaddrinfo


#: The functional proofs CI executes. Kept next to the offline tests below so a
#: new tool cannot be added to the repository and quietly stay unexecuted.
TOOL_PROOFS = ("chk_tuic", "chk_agg", "chk_xray", "chk_run", "e2e_run")

#: Scratch-directory prefixes the tools create inside the checkout. Strict
#: settings validation refuses an output path that escapes the project root, so
#: they cannot live in the system temp.
_TOOL_SCRATCH_GLOBS = ("vpnparser-e2e-*", "chk_run_*", "chk_agg_*")


def _run_tool(
    name: str, *args: str, cwd: Path = _ROOT
) -> subprocess.CompletedProcess[str]:
    """Run one tool under ``--offline`` from the selected project root."""
    return subprocess.run(
        [sys.executable, str(cwd / "tools" / f"{name}.py"), "--offline", *args],
        cwd=cwd,
        env={**os.environ, "VPNPARSER_PROJECT_ROOT": str(cwd)},
        capture_output=True,
        text=True,
        check=False,
        timeout=300,
    )


def _scratch_entries() -> set[str]:
    return {
        path.name for pattern in _TOOL_SCRATCH_GLOBS for path in _ROOT.glob(pattern)
    }


def test_ci_runs_every_tool_proof_offline(ci_workflow: dict[str, Any]) -> None:
    """The proofs are executed in CI, offline, and every tool is in the list.

    They used to be run by nobody: a tool that could not import ``src`` from a
    fresh clone, or that started depending on the network, was discovered by the
    next human who ran it — which is not a property anyone reviews in a diff.
    """
    jobs = ci_workflow["jobs"]
    assert "tools" in jobs, "CI has no job that runs the functional proofs"
    scripts = "\n".join(str(step.get("run", "")) for step in jobs["tools"]["steps"])
    assert "--offline" in scripts, (
        "the tools job must run the proofs with --offline, or the network block "
        "and the warning gate are not in force"
    )
    for name in TOOL_PROOFS:
        assert "tools/$tool.py" in scripts or name in scripts, (
            f"{name} is not in the CI tools job"
        )
    # Every proof must actually accept the flag, or the job dies on argument
    # parsing instead of proving anything.
    for name in TOOL_PROOFS:
        source = (_ROOT / "tools" / f"{name}.py").read_text(encoding="utf-8")
        assert "build_parser" in source, f"tools/{name}.py has no --offline flag"
        assert "start_session" in source, f"tools/{name}.py bypasses the harness"


def test_offline_harness_is_tracked_and_ships_with_the_tools() -> None:
    """The harness is a tracked file, and it is on the deploy manifest.

    The tools import it by name. Shipping them without it would leave every
    proof dead on arrival on the deployed tree (ModuleNotFoundError: _harness),
    and the failure would only surface on the server.
    """
    harness = _ROOT / "tools" / "_harness.py"
    assert harness.is_file()
    text = harness.read_text(encoding="utf-8")
    assert "class Session" in text
    for tool in TOOL_PROOFS:
        assert "from _harness import" in (_ROOT / "tools" / f"{tool}.py").read_text(
            encoding="utf-8"
        )
    entry = (_ROOT / "tools" / "deploy_vpnparser.ps1").read_text(encoding="utf-8")
    assert "tools/_harness.py" in entry, (
        "the shared harness is imported by the shipped tools but is not on the "
        "deploy manifest"
    )


def test_every_tool_proof_passes_offline_and_warns_about_nothing() -> None:
    """Run all five proofs under the network block; require silence.

    This is the check the warnings were hiding behind: ``chk_run.py`` and
    ``e2e_run.py`` printed "Whitelist balance: ... shortfall unfilled" and
    ``chk_xray.py`` printed the SSRF guard's refusal, and all three exited 0. A
    guard firing unexpectedly and a guard firing on purpose were then
    indistinguishable from a passing run, and an operator reading the CI log
    had no way to tell which was which.
    """
    before = _scratch_entries()
    for name in TOOL_PROOFS:
        result = _run_tool(name)
        assert result.returncode == 0, (
            f"tools/{name}.py --offline exited {result.returncode}\n"
            f"--- stdout ---\n{result.stdout}\n--- stderr ---\n{result.stderr}"
        )
        combined = result.stdout + result.stderr
        for marker in ("FAIL:", "Traceback", "UNEXPECTED", "network call:"):
            assert marker not in combined, (
                f"tools/{name}.py --offline reported {marker!r}\n{combined}"
            )
        assert "warnings=0" in result.stdout, (
            f"tools/{name}.py did not run the warning gate:\n{result.stdout}"
        )
    assert _scratch_entries() == before, (
        f"a tool left a scratch directory behind: {_scratch_entries() - before}"
    )


def test_tool_proof_fixture_cleanup_also_happens_on_failure(
    tmp_path: Path,
) -> None:
    """A broken proof must not leave a fixture in the checkout either.

    ``e2e_run.py`` kept its fixtures "for inspection" unconditionally, so every
    failed run added another ``vpnparser-e2e-*`` directory to the working tree
    (and to a PR, if one was open). The harness removes them always, and only
    keeps them for a run that passed AND asked for it.
    """
    before = _scratch_entries()
    failing = _ROOT / "tools" / "_harness_fixture_probe.py"
    failing.write_text(
        "import sys\n"
        "from pathlib import Path\n"
        "sys.path.insert(0, str(Path(__file__).resolve().parent))\n"
        "from _harness import build_parser, start_session\n"
        "\n"
        "def main():\n"
        "    args = build_parser('probe').parse_args()\n"
        "    session = start_session(args, 'probe')\n"
        "    session.scratch_dir('vpnparser-e2e-')\n"
        "    print('FAIL: on purpose')\n"
        "    return session.finish(False)\n"
        "\n"
        "sys.exit(main())\n",
        encoding="utf-8",
    )
    try:
        result = subprocess.run(
            [
                sys.executable,
                str(failing),
                "--offline",
                "--keep-fixtures",
            ],
            cwd=_ROOT,
            capture_output=True,
            text=True,
            check=False,
            timeout=120,
        )
        assert result.returncode == 1
        assert "FAIL: on purpose" in result.stdout
    finally:
        failing.unlink()
    assert _scratch_entries() == before, (
        "a failed run kept its fixtures even though --keep-fixtures was passed"
    )


def test_tool_proofs_write_nothing_into_the_published_output_directory() -> None:
    """Running a proof must not add a file to the tree it publishes from.

    The runner saves the config health history and the proxy-health history at
    the end of every run, and `health_history_enabled: false` is only the *read*
    switch — so both kept going to their project-relative defaults
    (`output/health-history.json`, `output/proxy-health-history.json`) on every
    invocation of `chk_run.py` and `e2e_run.py`. `output/` is what this project
    publishes, so a functional proof was adding files to the published set. The
    fixture settings now point both at the scratch directory, which is why this
    is worth asserting rather than trusting.
    """
    published = _ROOT / "output"
    before = {p.name for p in published.rglob("*")} if published.is_dir() else set()
    for name in ("chk_run", "e2e_run"):
        result = _run_tool(name)
        assert result.returncode == 0, result.stdout + result.stderr
    after = {p.name for p in published.rglob("*")} if published.is_dir() else set()
    assert after == before, (
        "a proof added files to output/: "
        f"{sorted(after - before)} (the scratch directory is removed with the run)"
    )


def test_tool_proofs_do_not_rewrite_existing_published_files(tmp_path: Path) -> None:
    """A proof must not change the CONTENT of files already in ``output/``.

    The sibling test above compares only file NAMES, so ``chk_run.py`` could
    overwrite ``output/locations/subscription-*.txt`` with its mocked
    ``de.server.net`` fixtures on every invocation: the names were unchanged,
    the published subscription silently became a fixture. The location output
    directory was the one publisher path the fixture settings did not redirect
    into the scratch dir.
    """
    # The harness resolves its scratch root relative to its own module. Copy
    # the proofs and their imports so both the scratch root and the publication
    # paths are confined to the fixture, even when the regression is present.
    shutil.copytree(
        _ROOT / "src", tmp_path / "src", ignore=shutil.ignore_patterns("__pycache__")
    )
    shutil.copyfile(_ROOT / "pyproject.toml", tmp_path / "pyproject.toml")
    tools = tmp_path / "tools"
    tools.mkdir()
    for name in ("_harness", "chk_run", "e2e_run"):
        shutil.copyfile(_ROOT / "tools" / f"{name}.py", tools / f"{name}.py")

    locations = tmp_path / "output" / "locations"
    locations.mkdir(parents=True)
    files = {
        locations / "subscription-DE.txt": b"existing DE fixture\n",
        locations / "subscription-RU.txt": b"existing RU fixture\n",
    }
    for path, content in files.items():
        path.write_bytes(content)
        os.utime(path, ns=(1_700_000_000_000_000_000, 1_700_000_000_000_000_000))
    before = {
        path: (content, path.stat().st_mtime_ns) for path, content in files.items()
    }

    for name in ("chk_run", "e2e_run"):
        result = _run_tool(name, cwd=tmp_path)
        assert result.returncode == 0, result.stdout + result.stderr
        changed = [
            path.name
            for path, snapshot in before.items()
            if not path.is_file()
            or (path.read_bytes(), path.stat().st_mtime_ns) != snapshot
        ]
        assert not changed, f"{name} rewrote published location files: {changed}"


def test_offline_harness_gate_behaviour(tmp_path: Path) -> None:
    """The block and the warning gate are properties of the harness itself.

    Driving it directly is what makes "CI runs these offline" mean something: a
    harness that silently stopped blocking, or that accepted any warning, would
    still let the job pass.
    """
    import importlib.util
    import logging
    import socket

    spec = importlib.util.spec_from_file_location(
        "_harness_under_test",
        _ROOT / "tools" / "_harness.py",
    )
    assert spec is not None and spec.loader is not None
    harness = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(harness)
    NetworkBlockedError = harness.NetworkBlockedError
    Session = harness.Session

    # 1) a real outbound call is refused and recorded.
    session = Session(tool="probe", offline=True, keep_fixtures=False)
    session.block_network()
    try:
        with pytest.raises(NetworkBlockedError):
            socket.getaddrinfo("example.com", 443)
        with pytest.raises(NetworkBlockedError):
            socket.create_connection(("93.184.216.34", 443), 1)
        blocked = socket.socket()
        with pytest.raises(NetworkBlockedError):
            blocked.connect(("93.184.216.34", 443))
        assert len(session._violations) == 3
    finally:
        session.unblock_network()
    # The block is gone again, or every later test in the session would run
    # without a resolver.
    assert socket.getaddrinfo is not None

    # 2) loopback stays reachable: the asyncio event loop builds its self-pipe
    # out of a socketpair at construction time, and a block that broke that
    # would fail every proof for an unrelated reason.
    session = Session(tool="probe", offline=True, keep_fixtures=False)
    session.block_network()
    try:
        server = socket.socket()
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        client = socket.socket()
        client.connect(server.getsockname())
        connected, _ = server.accept()
        connected.close()
        client.close()
        server.close()
        assert session._violations == []
    finally:
        session.unblock_network()

    # 3) an unexpected WARNING fails the run; a registered one does not, but
    #    only while it still happens (a registration is a two-way assertion).
    for logged, registered, want_ok in (
        (["boom"], [], False),
        (["boom", "boom"], ["boom"], True),
        ([], ["boom"], False),
        (["other"], ["boom"], False),
    ):
        session = Session(tool="probe", offline=True, keep_fixtures=False)
        session.capture_logs()
        for fragment in registered:
            session.expect_warning(fragment)
        for message in logged:
            logging.getLogger("src.probe").warning(message)
        assert (session.finish(True) == 0) is want_ok, (logged, registered)

    # 4) a live-mode session neither blocks nor captures, so the operator-facing
    #    behaviour of every tool is unchanged.
    live = Session(tool="probe", offline=False, keep_fixtures=False)
    live.block_network()
    live.capture_logs()
    assert live.finish(True) == 0

    # 5) the scratch directory is created and removed.
    live = Session(tool="probe", offline=False, keep_fixtures=False)
    scratch = live.scratch_dir("chk_run_", root=tmp_path)
    assert scratch.is_dir()
    assert live.finish(True) == 0
    assert not scratch.exists()


def test_harness_finish_restores_only_what_it_replaced_and_is_idempotent(
    tmp_path: Path,
) -> None:
    """A proof must hand the interpreter back exactly as it found it.

    The saved state used to be one flat mapping, and ``finish`` wrote the WHOLE
    of it back onto ``socket``. The two logging keys therefore landed on the
    socket module as attributes literally named "root.handlers"/"root.level",
    the root logger's own handlers were then read back out of a dict that had
    already been cleared (so the console handler was dropped and never
    returned), and a second ``finish`` emptied the root handlers again. In a
    process that ran one proof after another, the second one had no handler at
    all and its warning gate saw nothing.
    """
    import importlib.util
    import logging
    import socket

    spec = importlib.util.spec_from_file_location(
        "_harness_restore_under_test",
        _ROOT / "tools" / "_harness.py",
    )
    assert spec is not None and spec.loader is not None
    harness = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(harness)

    root = logging.getLogger()
    original_handlers = list(root.handlers)
    original_level = root.level
    socket_before = {
        name: getattr(socket, name)
        for name in (
            "getaddrinfo",
            "gethostbyname",
            "gethostbyname_ex",
            "create_connection",
            "socket",
        )
    }
    socket_names_before = set(vars(socket))
    logging_names_before = set(vars(logging))

    session = harness.Session(tool="probe", offline=True, keep_fixtures=False)
    session.block_network()
    session.capture_logs()
    assert root.handlers != original_handlers
    assert session.finish(True) == 0

    # The root logger has its own handlers and level back...
    assert root.handlers == original_handlers
    assert root.level == original_level
    # ...the socket module is exactly as it was...
    for name, value in socket_before.items():
        assert getattr(socket, name) is value, name
    assert set(vars(socket)) == socket_names_before, (
        "the harness left attributes on the socket module: "
        f"{sorted(set(vars(socket)) - socket_names_before)}"
    )
    assert set(vars(logging)) == logging_names_before, (
        "the harness left attributes on the logging module: "
        f"{sorted(set(vars(logging)) - logging_names_before)}"
    )
    # A handler installed after the run still receives records...
    seen: list[str] = []

    class _Probe(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            seen.append(record.getMessage())

    probe = _Probe()
    root.addHandler(probe)
    try:
        # ...and finishing twice changes nothing, and reports the same verdict.
        assert session.finish(True) == 0
        logging.getLogger("src.probe").warning("after the second finish")
        assert seen == ["after the second finish"], (
            "the second finish cleared the root logger's handlers"
        )
    finally:
        root.removeHandler(probe)
        root.handlers = original_handlers
        root.setLevel(original_level)

    # A live-mode session still neither blocks nor captures.
    live = harness.Session(tool="probe", offline=False, keep_fixtures=False)
    live.block_network()
    live.capture_logs()
    assert live.finish(True) == 0
    assert live.scratch_dir("chk_run_", root=tmp_path).is_dir()
    assert live.finish(True) == 0


def test_packaging_ships_src_root_and_entry_point(pyproject: dict[str, Any]) -> None:
    """A real install must not squat generic top-level names.

    `where = ["src"]` shipped aggregator/notify/parsers/publisher/scheduler/
    sources/utils/validators as GENERIC top-level packages (colliding with
    any other distribution's `utils`) and omitted src/main.py entirely — the
    documented `python -m src.main` was unimportable outside the repo.
    """
    packages = pyproject["tool"]["setuptools"]["packages"]
    assert "src" in packages
    assert "src.main" not in packages  # modules ride in the src package
    for pkg in packages:
        assert pkg == "src" or pkg.startswith("src."), (
            f"non-namespaced package {pkg!r} would squat site-packages"
        )
    scripts = pyproject["project"].get("scripts") or {}
    assert scripts.get("vpnparser") == "src.main:main"


def test_packaging_list_covers_every_src_subpackage(
    pyproject: dict[str, Any],
) -> None:
    """The hardcoded ``packages`` list must not miss a new subpackage.

    The explicit list (instead of ``[tool.setuptools.packages.find]``) is
    intentional: ``where = ["src"]`` flattened the tree and shipped generic
    top-level names (``utils``, ``parsers``, ...). This test is the safety
    net for the list — adding ``src/foo/__init__.py`` without listing
    ``src.foo`` fails here instead of silently shipping a broken wheel.
    """
    packages = set(pyproject["tool"]["setuptools"]["packages"])
    found: set[str] = set()
    for init in (_ROOT / "src").rglob("__init__.py"):
        rel = init.parent.relative_to(_ROOT)
        found.add(".".join(rel.parts))
    assert "src" in found, "src/__init__.py is missing"
    missing = found - packages
    assert not missing, f"packages list misses subpackages: {sorted(missing)}"


class TestSettingsSchemaEdges:
    @pytest.mark.parametrize(
        ("data", "match"),
        [
            ({"llm": {"api_key_env": ""}}, "non-empty string"),
            ({"llm": {"api_key_env": 1}}, "non-empty string"),
            ({"validator": {"geoip_api_url": 1}}, "string or null"),
            ({"llm": {"enabled": "true"}}, "expected boolean"),
            ({"validator": {"allowed_countries": "DE"}}, "expected list"),
            ({"validator": {"allowed_countries": ["DE", 1]}}, "non-empty string"),
            ({"validator": {"allowed_countries_by_list": {1: ["DE"]}}}, "strings"),
            (
                {
                    "validator": {
                        "allowed_countries_by_list": {
                            "blacklist": ["DE"],
                            "BLACKLIST": ["FI"],
                        }
                    }
                },
                "duplicate list_type",
            ),
            (
                {"validator": {"xray_probe_via_proxies_by_list": {"blacklist": "yes"}}},
                "expected boolean",
            ),
            (
                {"validator": {"tcp_max_alive_by_list": {"blacklist": "many"}}},
                "expected number",
            ),
            (
                {"validator": {"allowed_countries_by_list": {"blacklist": [1]}}},
                "non-empty string",
            ),
        ],
    )
    def test_schema_rejects_invalid_scalar_and_list_values(
        self, data: dict[str, Any], match: str
    ) -> None:
        with pytest.raises(SettingsValidationError, match=match):
            validate_settings_schema(data)

    def test_schema_rejects_invalid_proxy_pool_and_split_shapes(self) -> None:
        with pytest.raises(SettingsValidationError, match="two-item"):
            validate_settings_schema(
                {"validator": {"proxy_pool": {"probe_extra_targets": [["host"]]}}}
            )
        # A junk port used to survive the schema and then abort the whole
        # pool self-check mid-run (int() raised), which made a required pool
        # look empty and dropped the entire list.
        with pytest.raises(SettingsValidationError, match="expected number"):
            validate_settings_schema(
                {
                    "validator": {
                        "proxy_pool": {
                            "probe_extra_targets": [["host", "not-a-port"]],
                        },
                    },
                }
            )
        with pytest.raises(SettingsValidationError, match="positive integer"):
            validate_settings_schema(
                {
                    "validator": {"proxy_pool": {"probe_extra_targets": [["host", 0]]}},
                }
            )
        with pytest.raises(SettingsValidationError, match="1..65535"):
            validate_settings_schema(
                {
                    "validator": {
                        "proxy_pool": {"probe_extra_targets": [["host", 70000]]},
                    },
                }
            )
        with pytest.raises(SettingsValidationError, match="non-empty host"):
            validate_settings_schema(
                {
                    "validator": {
                        "proxy_pool": {"probe_extra_targets": [["", 443]]},
                    },
                }
            )
        with pytest.raises(SettingsValidationError, match="unknown key"):
            validate_settings_schema(
                {"validator": {"proxy_pool": {"health": {"mystery": True}}}}
            )
        with pytest.raises(SettingsValidationError, match="expected boolean"):
            validate_settings_schema(
                {"validator": {"proxy_pool": {"health": {"health_enabled": "yes"}}}}
            )
        with pytest.raises(SettingsValidationError, match="expected number"):
            validate_settings_schema(
                {"validator": {"proxy_pool": {"max_candidates": "many"}}}
            )
        with pytest.raises(SettingsValidationError, match="unknown list_type"):
            validate_settings_schema(
                {"publisher": {"split_output_files": {"surprise": "out.txt"}}}
            )
        with pytest.raises(SettingsValidationError, match="non-empty string"):
            validate_settings_schema(
                {"publisher": {"split_output_files": {"blacklist": ""}}}
            )

    def test_optional_string_accepts_null(self) -> None:
        data = {"validator": {"proxy_url": None}}
        assert validate_settings_schema(data) is data

    def test_validate_settings_alias_returns_input(self) -> None:
        data = {"llm": {"enabled": False}}
        assert validate_settings(data) is data

    def test_lenient_loader_strict_flag_delegates(self, tmp_path) -> None:
        path = tmp_path / "settings.yaml"
        path.write_text("llm:\n  enabled: false\n", encoding="utf-8")
        assert load_settings(str(path), strict=True) == {"llm": {"enabled": False}}

    def test_strict_loader_wraps_unexpected_schema_errors(
        self, tmp_path, monkeypatch
    ) -> None:
        path = tmp_path / "settings.yaml"
        path.write_text("llm:\n  enabled: false\n", encoding="utf-8")

        def fail_schema(_data):
            raise ValueError("schema exploded")

        monkeypatch.setattr(
            "src.scheduler.settings.validate_settings_schema", fail_schema
        )
        with pytest.raises(RuntimeError, match="failed schema validation"):
            load_settings_strict(str(path))

    def test_settings_paths_validate_health_and_split_files(self, tmp_path) -> None:
        base = tmp_path / "base"
        base.mkdir()
        data = {
            "validator": {
                "proxy_pool": {
                    "health": {"health_history_file": "output/proxy-health.json"}
                }
            },
            "publisher": {"split_output_files": {"blacklist": "output/blacklist.txt"}},
        }
        result = validate_settings_paths(data, base_dir=base)
        assert result == data
        bad = {
            "validator": {
                "proxy_pool": {
                    "health": {"health_history_file": "../proxy-health.json"}
                }
            }
        }
        with pytest.raises(SettingsValidationError, match="unsafe path"):
            validate_settings_paths(bad, base_dir=base)
