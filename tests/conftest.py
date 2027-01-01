"""Shared pytest fixtures.

The suite must never touch the developer's machine. Two independent seams leak
out of a plain ``pytest`` run, and both are pinned here:

*Project root.* Several tests drive a full
:class:`~src.scheduler.runner.PipelineRunner` run, and the production defaults
for the health-history files are *project-relative*
(``output/health-history.json``, ``output/proxy-health-history.json``). Without
isolation those runs overwrite real pipeline artifacts, so a plain ``pytest``
between two production runs silently rewrites the health/ban history.
:func:`_isolated_project_root` repoints the anchor used by
:func:`src.utils.paths.resolve_safe_output_path` at a per-test temp directory.
A test that genuinely needs the real project root can opt out with
``@pytest.mark.real_project_root``.

*System temp dir.* :func:`src.validators.xray_probe._sweep_stale_probe_dirs`
runs on a worker thread at the start of every probe stage, reads
``tempfile.gettempdir()`` and ``rmtree``-s every ``vpnparser-xray-*`` /
``vpnparser-singbox-*`` directory it finds older than ten minutes. That is a
licence to delete the developer's leftovers, so the lookup is redirected, not
merely documented:

- :func:`_session_probe_temp_root` (session-scoped, autouse) pins the lookup
  for the whole session, which is what covers the higher-scoped fixtures — a
  module-scoped fixture is instantiated *before* any function-scoped one, so
  the end-to-end pipeline run used to execute the sweep against the real
  ``%TEMP%``.
- :func:`_isolated_probe_temp_root` (function-scoped, autouse) narrows it to
  the running test's own ``tmp_path``, so no test can enumerate, sweep or
  delete a directory planted by another test.
- :func:`pin_probe_temp_root` builds the replacement and is fail-closed: a root
  that *is* the real ``%TEMP%``, or one outside the session's temp sandbox,
  raises instead of quietly letting a sweep reach it. A test that needs an
  alternate root asks for one explicitly (see :func:`nested_probe_tempdir`) —
  there is no path back to the real system temp.

Production keeps its ``%TEMP%`` default; only the tests change. The other
autouse fixtures keep per-test state from leaking: :func:`_restore_environ`
(snapshots ``os.environ``), :func:`_clear_address_verdict_cache`,
:func:`_clear_probe_port_reservations`, :func:`_isolate_validator_proxy` and
:func:`_block_real_network`.

:func:`VPNPARSER_PROJECT_ROOT` outranks the anchor, so an exported copy of that
variable used to make every output path resolve against the real tree — exactly
what this module exists to prevent. :func:`_restore_environ` now drops it for
each test; a higher-scoped fixture that needs a project root of its own sets it
back explicitly for the duration of its own body (see ``test_e2e_pipeline``).

The module also exports the shared test doubles every fake-clock test needs:
:class:`ScriptedClock` and :class:`ManualClock` stand in for a ``time`` module,
and :func:`isolated_probe_tempdir` names the temp root a test's probe sweep is
pinned to. See their docstrings for why the fake clocks fake named seams only.
"""

from __future__ import annotations

import contextlib
import os
import shutil
import socket
import tempfile
import time
from collections.abc import Callable, Iterator, Sequence
from contextlib import AbstractContextManager
from functools import partial
from pathlib import Path
from typing import Any

import pytest

from src.utils import paths as paths_module

_REAL_PROJECT_ROOT = Path(__file__).resolve().parents[1]
_CONFIG_FIXTURE_NAMES = ("settings.yaml", "sources.json")

# The machine's real temp dir, resolved at import time — before any fixture
# replaces the lookup. The probe sweep reads `tempfile.gettempdir()`, so the
# suite owns that attribute; keeping the original around lets the guard below
# recognise (and refuse) the real one instead of trusting every caller.
_REAL_SYSTEM_TEMPDIR = os.path.normcase(tempfile.gettempdir())

# Root of the session-wide temp sandbox, published by `_session_probe_temp_root`
# before the first test runs. Every temp root the suite hands to production code
# must live under it.
_PROBE_TEMP_SANDBOX: Path | None = None


def _normalized(path: Path | str) -> Path:
    """Comparable form of a path (case- and separator-insensitive on Windows)."""
    return Path(os.path.normcase(os.path.abspath(str(path))))


def real_system_tempdir() -> Path:
    """The machine's real temp dir, as it was before the suite pinned it.

    Exposed so a test can state what an *unpinned* run would have enumerated —
    and prove the pin is in place — without the test ever writing to, reading
    from or deleting anything in that directory.
    """
    return Path(_REAL_SYSTEM_TEMPDIR)


def pin_probe_temp_root(root: Path) -> Callable[[], str]:
    """Build this suite's ``tempfile.gettempdir`` replacement for *root*.

    Fail-closed on purpose. ``_sweep_stale_probe_dirs`` treats whatever this
    returns as the sandbox it may ``rmtree`` ``vpnparser-*`` directories from,
    so a root that *is* the developer's ``%TEMP%`` — or one that escapes the
    session's sandbox entirely — raises here instead of degrading into a silent
    fallback that hands a test the right to delete real leftovers.
    """
    sandbox = _PROBE_TEMP_SANDBOX
    if sandbox is None:
        raise RuntimeError("probe temp sandbox is not initialised")
    candidate = _normalized(root)
    if candidate == _normalized(_REAL_SYSTEM_TEMPDIR):
        raise AssertionError(
            f"refusing to pin the probe sweep at the real system temp dir: {root}"
        )
    if not candidate.is_relative_to(_normalized(sandbox)):
        raise AssertionError(
            f"probe temp root {root} is outside the session temp sandbox {sandbox}"
        )
    return lambda: str(root)


def _assert_probe_temp_isolated() -> None:
    """Fail a test that left the sweep pointed somewhere it should not be."""
    sandbox = _PROBE_TEMP_SANDBOX
    assert sandbox is not None, "probe temp sandbox was not initialised"
    current = _normalized(tempfile.gettempdir())
    assert current != _normalized(_REAL_SYSTEM_TEMPDIR), (
        f"a test left the probe sweep pointed at the real system temp dir: {current}"
    )
    assert current.is_relative_to(_normalized(sandbox)), (
        f"a test left the probe sweep outside the temp sandbox: {current}"
    )


def pytest_configure(config: pytest.Config) -> None:
    """Register the opt-out marker used by :func:`_isolated_project_root`."""
    config.addinivalue_line(
        "markers",
        "real_project_root: run against the real repository root instead of a "
        "temp directory (opts out of output-path isolation).",
    )


@pytest.fixture(autouse=True, scope="session")
def _session_probe_temp_root(
    tmp_path_factory: pytest.TempPathFactory,
) -> Iterator[Path]:
    """Own the probe sweep's temp root for the whole session.

    A function-scoped autouse fixture is instantiated *after* the higher-scoped
    fixtures that depend on it, so the module-scoped end-to-end pipeline run in
    ``test_e2e_pipeline.py`` — which drives the real probe stage, sweep included
    — used to see the developer's real ``%TEMP%``. Pinning the lookup once, at
    session scope, is what makes the guarantee session-wide rather than
    per-test-only.
    """
    global _PROBE_TEMP_SANDBOX  # noqa: PLW0603 — one sandbox for the session
    sandbox = tmp_path_factory.getbasetemp()
    _PROBE_TEMP_SANDBOX = sandbox
    monkeypatch = pytest.MonkeyPatch()
    monkeypatch.setattr(tempfile, "gettempdir", pin_probe_temp_root(sandbox))
    try:
        yield sandbox
    finally:
        monkeypatch.undo()
        _PROBE_TEMP_SANDBOX = None


@pytest.fixture(scope="session")
def probe_temp_sandbox(_session_probe_temp_root: Path) -> Path:
    """The session-wide temp root every pinned probe-temp root lives under.

    Named rather than private so a test can assert the chain the safety
    argument rests on: the root production code is handed is inside this
    sandbox, and the sandbox is not the machine's ``%TEMP%``.
    """
    return _session_probe_temp_root


@pytest.fixture(autouse=True)
def _isolated_probe_temp_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> Iterator[Path]:
    """Give every test its own probe-temp root, by default rather than on request.

    The stale-probe-dir sweep deletes what it finds, so an inherited root means
    an inherited permission to delete: a directory planted by one test could be
    swept by the next. Narrowing the session-wide root to ``tmp_path`` keeps
    both the enumeration set and the blast radius per test.
    """
    monkeypatch.setattr(tempfile, "gettempdir", pin_probe_temp_root(tmp_path))
    yield tmp_path
    # A test that re-pinned the seam somewhere else is caught here rather than
    # quietly handing the *next* test a root nobody asked for.
    _assert_probe_temp_isolated()


@pytest.fixture(autouse=True)
def _isolated_project_root(
    request: pytest.FixtureRequest,
    tmp_path_factory: pytest.TempPathFactory,
    monkeypatch: pytest.MonkeyPatch,
) -> Iterator[Path | None]:
    """Redirect project-relative output paths into a per-test temp root."""
    if request.node.get_closest_marker("real_project_root"):
        yield None
        return

    root = tmp_path_factory.mktemp("project_root")
    # resolve_safe_output_path() locates the root by this anchor; create it so
    # the temp root looks like a real project to any non-patched lookup.
    (root / "pyproject.toml").write_text("", encoding="utf-8")
    config_dir = root / "config"
    config_dir.mkdir()
    for name in _CONFIG_FIXTURE_NAMES:
        shutil.copyfile(_REAL_PROJECT_ROOT / "config" / name, config_dir / name)

    monkeypatch.setattr(
        paths_module,
        "_find_project_root",
        lambda anchor="pyproject.toml": root,
    )
    yield root


@pytest.fixture(autouse=True)
def _clear_address_verdict_cache() -> Iterator[None]:
    """Keep the SSRF guard's host verdicts from leaking between tests."""
    from src.validators import address_guard

    address_guard.clear_verdict_cache()
    try:
        yield
    finally:
        address_guard.clear_verdict_cache()


@pytest.fixture(autouse=True)
def _clear_probe_port_reservations() -> Iterator[None]:
    """Keep the probe port-reservation sets from leaking between tests.

    ``xray_probe._reserved_ports``/``_quarantined_ports`` are process-global by
    design (two concurrent probes must never be handed one number, and a
    number whose child could not be confirmed dead must stay out of
    circulation). A test that ends with a quarantined number would otherwise
    let the next test's ``_free_local_port`` re-prove �?" and hand out �?" that
    number, so both sets start and end every test empty, as a fresh process
    does.
    """
    from src.validators import xray_probe

    def _clear() -> None:
        xray_probe._reserved_ports.clear()
        xray_probe._quarantined_ports.clear()

    _clear()
    try:
        yield
    finally:
        _clear()


@pytest.fixture(autouse=True)
def _restore_environ() -> Iterator[None]:
    """Undo any ``os.environ`` mutation a test performs without monkeypatch.

    ``VPNPARSER_PROJECT_ROOT`` is removed rather than restored: it takes
    precedence over the anchor :func:`_isolated_project_root` patches, so
    leaving an exported copy in place would send every relative output path back
    to the real working tree for the rest of the session.
    """
    snapshot = dict(os.environ)
    try:
        yield
    finally:
        os.environ.clear()
        os.environ.update(snapshot)
        os.environ.pop("VPNPARSER_PROJECT_ROOT", None)


@pytest.fixture(autouse=True)
def _isolate_validator_proxy(monkeypatch: pytest.MonkeyPatch) -> None:
    """Drop an ambient ``VALIDATOR_PROXY`` for every test.

    ``liveness._validator_proxy_urls`` treats the environment variable as an
    explicit ``proxy_url`` when the setting is empty, so a developer (or CI
    runner) with the variable exported silently changes what the validator
    probes — and any test that expects the empty/pool path fails for a reason
    that has nothing to do with the code under test. Tests that need the
    variable set it back with ``monkeypatch.setenv``, which is applied after
    this fixture.
    """
    monkeypatch.delenv("VALIDATOR_PROXY", raising=False)


class ScriptedClock:
    """Stand-in for the ``time`` module that fakes only the seams it names.

    One value per call is replayed for each named seam, the last value of a
    script repeating (a stage that polls its deadline needs no script tail):
    ``ScriptedClock(monotonic=[0.0, 100.0])``. Everything *not* named is
    delegated to the real :mod:`time` module, which is the whole point: a
    stand-in that fakes the entire module hands unrelated code a clock it
    cannot be used with. :func:`src.validators.xray_probe.
    _sweep_stale_probe_dirs` compares ``time.time()`` against real directory
    mtimes, so a whole-module ``MagicMock`` raised ``TypeError`` there — but
    only on a machine where an earlier real run had left a ``vpnparser-*``
    directory behind in the system temp dir, which is what turned a test bug
    into a once-seen, never-reproduced flake. A seam nobody declared is the
    host's real clock, so a fake can never be compared against real data.
    """

    def __init__(self, **scripts: Sequence[float]) -> None:
        for name, values in scripts.items():
            if not values:
                raise ValueError(f"empty script for time.{name}")
        self._scripts = {name: list(values) for name, values in scripts.items()}
        self._cursors = dict.fromkeys(self._scripts, 0)

    def __getattr__(self, name: str) -> Any:
        scripts = self.__dict__.get("_scripts") or {}
        if name not in scripts:
            return getattr(time, name)
        return partial(self._next, name)

    def _next(self, name: str) -> float:
        values = self._scripts[name]
        index = min(self._cursors[name], len(values) - 1)
        self._cursors[name] = index + 1
        return values[index]


class ManualClock:
    """Stand-in for the ``time`` module whose value the test moves itself.

    Same delegation rule as :class:`ScriptedClock` — only the seams named in
    ``faked`` are fake, everything else stays the host's real clock — but the
    faked seams share one value the test advances with :meth:`advance`. A test
    that models work as "the probe took 3 s" needs the clock to be *state*, not
    a script of values consumed in an order the code under test decides.
    """

    def __init__(self, start: float = 0.0, *faked: str) -> None:
        self.now = start
        self._faked = frozenset(faked or ("monotonic",))

    def advance(self, seconds: float) -> None:
        self.now += seconds

    def __getattr__(self, name: str) -> Any:
        if name not in (self.__dict__.get("_faked") or frozenset()):
            return getattr(time, name)
        return self._value

    def _value(self) -> float:
        return self.now


@pytest.fixture
def isolated_probe_tempdir(_isolated_probe_temp_root: Path) -> Path:
    """The temp root this test's probe sweep is pinned to (its own ``tmp_path``).

    Every test already gets one from :func:`_isolated_probe_temp_root`; asking
    for it by name is how a test says "the set of directories the sweep may see
    is mine to fill". :func:`nested_probe_tempdir` is the escape hatch for a
    test that needs a *different* set — a nested root it pins for the duration
    of a ``with`` block. Neither can end up on the real system temp dir.
    """
    return _isolated_probe_temp_root


@pytest.fixture
def nested_probe_tempdir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> Iterator[Callable[[str], AbstractContextManager[Path]]]:
    """Pin the probe sweep at a nested root of this test's own temp tree.

    The suite-wide pin is a safety net, not a straitjacket: a test that needs a
    different set of directories visible to the sweep asks for one by name,
    scoped to a ``with`` block, so the default root is restored afterwards::

        with nested_probe_tempdir("system_temp") as root:
            ...  # the sweep sees `root`, and only `root`

    The nested root is still inside the session sandbox, so this widens what a
    test can look at without ever restoring the developer's ``%TEMP%``.
    """

    @contextlib.contextmanager
    def _nested(name: str) -> Iterator[Path]:
        root = tmp_path / name
        root.mkdir(parents=True, exist_ok=True)
        with monkeypatch.context() as scoped:
            scoped.setattr(tempfile, "gettempdir", pin_probe_temp_root(root))
            yield root

    yield _nested


def install_network_guard(monkeypatch: pytest.MonkeyPatch) -> None:
    """Patch :func:`socket.getaddrinfo` so only local resolution gets through.

    Split out of the autouse fixture because a higher-scoped fixture (the
    module-scoped full-pipeline run in ``test_e2e_pipeline.py``) executes
    *before* any function-scoped autouse fixture is set up, and it must not be
    the one place in the suite with real DNS enabled.

    Loopback, IP literals and locally-rejected hostnames (bad IDNA labels,
    which raise before any DNS query) pass through to the real resolver;
    everything else fails fast instead of hitting the network. Tests that need
    DNS replace the guard again with their own fake via ``monkeypatch``.
    """
    if os.environ.get("VPNPARSER_ALLOW_NET") == "1":
        return
    original = socket.getaddrinfo

    def _guarded(
        host: object, *args: object, **kwargs: object
    ) -> list[tuple[int, int, int, str, tuple[object, ...]]]:
        assert isinstance(host, str)
        if host in ("localhost", "127.0.0.1", "::1"):
            return original(host, *args, **kwargs)  # type: ignore[arg-type]
        try:
            import ipaddress

            ipaddress.ip_address(host.strip().strip("[]"))
        except ValueError:
            pass
        else:
            return original(host, *args, **kwargs)  # type: ignore[arg-type]
        try:
            host.encode("idna")
        except UnicodeError:
            # Rejected locally without a DNS query — let the real resolver
            # raise it so callers see the genuine UnicodeError path.
            return original(host, *args, **kwargs)  # type: ignore[arg-type]
        raise RuntimeError(
            f"real network blocked in tests: getaddrinfo({host!r}); "
            "mock socket.getaddrinfo or set VPNPARSER_ALLOW_NET=1"
        )

    monkeypatch.setattr(socket, "getaddrinfo", _guarded)


@pytest.fixture(autouse=True)
def _block_real_network(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Fail-closed guard against real DNS in tests (opt-out via env).

    Set ``VPNPARSER_ALLOW_NET=1`` to disable. The guard patches
    :func:`socket.getaddrinfo` only — tests that need DNS replace it again
    with their own fake via ``monkeypatch`` (applied after this fixture).
    """
    install_network_guard(monkeypatch)
    yield


@pytest.fixture
def no_publish_target(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep per-file publisher doubles isolated from Actions' batch target."""
    for variable in ("GITHUB_OWNER", "GITHUB_REPO", "GITHUB_REPOSITORY"):
        monkeypatch.delenv(variable, raising=False)


@pytest.fixture
def github_api_dns(monkeypatch: pytest.MonkeyPatch) -> None:
    """Resolve only the GitHub API for tests with a mocked publisher."""
    guarded = socket.getaddrinfo

    def resolve(host, *args, **kwargs):
        if host == "api.github.com":
            host = "140.82.112.6"
        return guarded(host, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", resolve)
