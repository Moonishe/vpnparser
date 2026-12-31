"""Windows orphan-process prevention for the probe subprocesses.

The regression this file exists for: interrupting ``python -m src.main --run``
and killing the parent left every in-flight probe child alive, each still
holding the SOCKS port it was bound to. ``terminate()``/``kill()`` and the port
quarantine live in the parent, so an interrupt that removes the parent outright
runs none of them.

Three layers of coverage:

- the ctypes declarations, so a wrong structure size cannot pass unnoticed;
- the failure handling, driven through a fake ``kernel32`` so the Windows-only
  branches are covered on every platform (the 97% coverage ratchet runs on
  Linux CI, where none of them would otherwise be reached);
- the real mechanism, Windows only: a child that outlives the abrupt death of
  the process that owns its job.
"""

from __future__ import annotations

import asyncio
import contextlib
import ctypes
import functools
import logging
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path
from unittest.mock import AsyncMock

import pytest

from src.parsers.base import Config
from src.utils import win_job
from src.validators import singbox_probe as sb
from src.validators import xray_probe as xp

_IS_WINDOWS = sys.platform == "win32"
_WINDOWS_ONLY = pytest.mark.skipif(
    not _IS_WINDOWS,
    reason="Windows job objects only exist on Windows",
)

#: Win32 constants for the liveness probe below. Deliberately independent of
#: anything in ``src.utils.win_job``: a test that asked the module under test
#: whether its own job object worked could not tell a working mechanism from a
#: broken one that reported success.
_SYNCHRONIZE = 0x00100000
_PROCESS_TERMINATE = 0x0001
_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_WAIT_TIMEOUT = 0x00000102
_STILL_ACTIVE = 259

#: How long a real child may take to disappear. The kill is the OS tearing down
#: a job, so the process is already on its way when its owner dies; the bound is
#: generous only so a loaded runner fails slowly instead of flaking.
_EXIT_LIMIT_SECONDS = 20.0
_SPAWN_LIMIT_SECONDS = 45.0
#: A harmless long-lived child — the same interpreter as everything else in the
#: suite, so "an unrelated process with the same name" is a real same-name match.
_SLEEPER = "import time; time.sleep(600)"

#: A job-owning helper that reports its child's pid and then does nothing
#: useful, so nothing but the job can end the child. ``mode=close`` hands the
#: job handle back first (the normal-cleanup path); ``mode=hold`` never does, so
#: the only thing left is the owner dying.
_HELPER_SOURCE = """\
import subprocess
import sys
import time
from pathlib import Path

project_root, pid_file, mode = sys.argv[1:4]
sys.path.insert(0, project_root)

from src.utils.win_job import ProcessJob

child = subprocess.Popen(sys.argv[4:])
job = ProcessJob()
assigned = job.assign(child.pid)
Path(pid_file).write_text(f"{child.pid} {assigned}", encoding="utf-8")
if mode == "close":
    job.close()
    raise SystemExit(0)
time.sleep(600)
"""


@pytest.fixture(autouse=True)
def _clear_reported_problems() -> Iterator[None]:
    """Keep the once-per-reason log from leaking between tests.

    ``_reported_problems`` is process-global on purpose (a degraded job object
    must say so once per run, not once per probe), so a test that triggers a
    reason would otherwise silence it for every later test in the session.
    """
    win_job._reported_problems.clear()
    try:
        yield
    finally:
        win_job._reported_problems.clear()


@functools.cache
def _win32() -> ctypes.CDLL:
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]
    kernel32.OpenProcess.restype = ctypes.c_void_p
    kernel32.CloseHandle.restype = ctypes.c_int
    kernel32.WaitForSingleObject.restype = ctypes.c_uint32
    kernel32.GetExitCodeProcess.restype = ctypes.c_ulong
    return kernel32


def _process_alive(pid: int) -> bool:
    """Whether *pid* is still running, read straight from the OS.

    ``os.kill(pid, 0)`` is not an option here: on Windows it calls
    ``TerminateProcess``, so the "is it alive?" probe would kill the very
    process it is asking about. A pid whose process is gone cannot be opened at
    all, which is the ordinary answer here rather than an error.
    """
    kernel32 = _win32()
    handle = kernel32.OpenProcess(
        _SYNCHRONIZE | _PROCESS_QUERY_LIMITED_INFORMATION, False, pid
    )
    if not handle:
        return False
    try:
        if kernel32.WaitForSingleObject(handle, 0) != _WAIT_TIMEOUT:
            return False
        code = ctypes.c_ulong()
        kernel32.GetExitCodeProcess(handle, ctypes.byref(code))
        return code.value == _STILL_ACTIVE
    finally:
        kernel32.CloseHandle(handle)


def _wait_until_gone(pid: int, limit: float = _EXIT_LIMIT_SECONDS) -> bool:
    deadline = time.monotonic() + limit
    while time.monotonic() < deadline:
        if not _process_alive(pid):
            return True
        time.sleep(0.05)
    return False


def _kill_pid(pid: int) -> None:
    """Terminate a raw pid, so a failed assertion leaves no sleeper behind."""
    if not _process_alive(pid):
        return
    kernel32 = _win32()
    handle = kernel32.OpenProcess(
        _PROCESS_QUERY_LIMITED_INFORMATION | _PROCESS_TERMINATE, False, pid
    )
    if not handle:
        return
    with contextlib.suppress(OSError):
        kernel32.TerminateProcess(handle, 1)
    kernel32.CloseHandle(handle)


def _start_sleeper() -> subprocess.Popen[bytes]:
    """A long-lived child of THIS process, deliberately in no job at all."""
    return subprocess.Popen([sys.executable, "-c", _SLEEPER])


def _stop(process: subprocess.Popen[bytes]) -> None:
    """Best-effort teardown, so a failing assertion leaves nothing behind."""
    if process.poll() is None:
        with contextlib.suppress(OSError):
            process.kill()
    with contextlib.suppress(Exception):
        process.wait(timeout=15)


def _start_helper(tmp_path: Path, mode: str) -> tuple[subprocess.Popen[bytes], Path]:
    """Run the job-owning helper; return it and the file it reports its child in."""
    script = tmp_path / f"job_owner_{mode}.py"
    script.write_text(_HELPER_SOURCE, encoding="utf-8")
    pid_file = tmp_path / f"child_{mode}.pid"
    process = subprocess.Popen(
        [
            sys.executable,
            str(script),
            str(Path(__file__).resolve().parents[1]),
            str(pid_file),
            mode,
            sys.executable,
            "-c",
            _SLEEPER,
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return process, pid_file


def _await_helper_child(pid_file: Path, owner: subprocess.Popen[bytes]) -> int:
    """Return the child's pid once the helper reports it as assigned."""
    deadline = time.monotonic() + _SPAWN_LIMIT_SECONDS
    while time.monotonic() < deadline:
        try:
            reported = pid_file.read_text(encoding="utf-8").strip()
        except OSError:
            reported = ""
        if reported:
            pid_text, assigned = reported.split()
            assert assigned == "True", "the helper could not assign its own child"
            return int(pid_text)
        if owner.poll() is not None:
            pytest.fail(
                f"the job-owning helper exited before reporting: {owner.returncode}"
            )
        time.sleep(0.05)
    pytest.fail("the job-owning helper never reported its child pid")


# --------------------------------------------------------------------------
# The ctypes declarations
# --------------------------------------------------------------------------


def test_structures_match_the_windows_layout() -> None:
    """The declared sizes must be the ones ``SetInformationJobObject`` expects.

    Checked on every platform, and derived from the documented C layout instead
    of copied out of ctypes: a declaration that silently shrank would put
    ``LimitFlags`` outside the bytes the kernel reads, and the job would be
    created without the kill-on-close limit — silently, and only on Windows.
    """
    word = ctypes.sizeof(ctypes.c_size_t)
    padding = max(0, word - 4)  # a DWORD is padded out to the next boundary
    # LARGE_INTEGER x2, DWORD, pad, SIZE_T x2, DWORD, pad, ULONG_PTR, DWORD x2
    expected_basic = 2 * 8 + 4 + padding + 2 * word + 4 + padding + word + 4 + 4
    assert expected_basic == (64 if word == 8 else 40)
    assert ctypes.sizeof(win_job._JobObjectBasicLimitInformation) == expected_basic
    assert ctypes.sizeof(win_job._IoCounters) == 6 * 8
    assert ctypes.sizeof(win_job._JobObjectExtendedLimitInformation) == (
        expected_basic + 6 * 8 + 4 * word
    )
    # The offset of the flag is what actually decides whether it is read.
    assert win_job._JobObjectBasicLimitInformation.LimitFlags.offset == 2 * 8


def test_platform_reports_job_object_support() -> None:
    assert win_job.job_objects_available() is _IS_WINDOWS


def test_availability_agrees_with_the_real_binding(monkeypatch) -> None:
    """``sys.platform`` alone claimed a guarantee the process cannot deliver.

    Without ``ctypes.WinDLL`` every ``ProcessJob`` is inert while
    ``job_objects_available()`` still answered True, so the two paths for the
    same question disagreed on exactly the host that has no job objects.
    """
    cached = win_job._kernel32
    # The loader is functools.cache'd for the life of the process, so a
    # binding removed here is only observable after clearing it.
    cached.cache_clear()
    try:
        monkeypatch.delattr(ctypes, "WinDLL", raising=False)
        assert win_job.job_objects_available() is False
        assert win_job.ProcessJob().available is False
    finally:
        cached.cache_clear()


# --------------------------------------------------------------------------
# Failure handling, through a fake kernel32 (runs everywhere)
# --------------------------------------------------------------------------


class _FakeKernel32:
    """Answers the job-object calls the helper makes, on cue.

    Handles are plain ints because that is what a real ``HANDLE`` comes back as
    through ctypes — the helper converts with ``int()``, and a fake returning an
    object would exercise a different path.
    """

    def __init__(
        self,
        *,
        job_handle: int = 4242,
        last_error: int = 0,
        create_ok: bool = True,
        limits_ok: bool = True,
        open_ok: bool = True,
        assign_ok: bool = True,
    ) -> None:
        self.job_handle = job_handle
        self.last_error = last_error
        self.create_ok = create_ok
        self.limits_ok = limits_ok
        self.open_ok = open_ok
        self.assign_ok = assign_ok
        self.calls: list[tuple[str, int]] = []
        self.closed: list[int] = []
        self.limit_flags: list[int] = []
        self.info_class: list[int] = []
        self.info_length: list[int] = []
        self.access: list[int] = []
        #: Exit code ``GetExitCodeProcess`` reports: ``STILL_ACTIVE`` by default,
        #: so an assignment refusal is diagnosed as the nesting case.
        self.exit_code: int = win_job._STILL_ACTIVE
        self.exit_code_ok: bool = True

    # -- the API surface ---------------------------------------------------

    def CreateJobObjectW(self, *_args: object) -> int:  # noqa: N802
        return self.job_handle if self.create_ok else 0

    def SetInformationJobObject(  # noqa: N802
        self,
        handle: int,
        info_class: int,
        info: object,
        length: int,
    ) -> int:
        self.calls.append(("limits", int(handle)))
        self.info_class.append(info_class)
        self.info_length.append(length)
        # Read the flag the way the kernel does: through the pointer it was
        # handed, not off the local structure.
        limits = ctypes.cast(
            info, ctypes.POINTER(win_job._JobObjectExtendedLimitInformation)
        ).contents.BasicLimitInformation.LimitFlags
        self.limit_flags.append(int(limits))
        return 1 if self.limits_ok else 0

    def OpenProcess(self, access: int, _inherit: int, pid: int) -> int:  # noqa: N802
        self.access.append(access)
        self.calls.append(("open", pid))
        return 777 if self.open_ok else 0

    def AssignProcessToJobObject(self, _job: int, process: int) -> int:  # noqa: N802
        self.calls.append(("assign", process))
        return 1 if self.assign_ok else 0

    def GetExitCodeProcess(self, _process: int, code_ptr: object) -> int:  # noqa: N802
        ctypes.cast(
            code_ptr, ctypes.POINTER(ctypes.c_ulong)
        ).contents.value = self.exit_code
        return 1 if self.exit_code_ok else 0

    def CloseHandle(self, handle: int) -> int:  # noqa: N802
        self.closed.append(int(handle))
        return 1

    def GetLastError(self) -> int:  # noqa: N802
        return self.last_error


@pytest.fixture
def fake_kernel32(monkeypatch: pytest.MonkeyPatch) -> Iterator[_FakeKernel32]:
    """Serve a fake kernel32, resetting the module's cached loader around it."""
    cached = win_job._kernel32
    cached.cache_clear()
    fake = _FakeKernel32()
    monkeypatch.setattr(win_job, "_kernel32", lambda: fake)
    yield fake
    cached.cache_clear()


def _warnings(caplog: pytest.LogCaptureFixture) -> list[str]:
    return [
        record.getMessage()
        for record in caplog.records
        if record.levelname == "WARNING"
    ]


def test_job_is_created_with_the_kill_on_close_limit(fake_kernel32, caplog) -> None:
    with caplog.at_level(logging.DEBUG, logger=win_job.__name__):
        job = win_job.ProcessJob()
    assert job.available is True
    assert job.assigned is False
    assert fake_kernel32.limit_flags == [win_job._JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE]
    assert fake_kernel32.info_class == [win_job._JOB_OBJECT_EXTENDED_LIMIT_INFORMATION]
    assert fake_kernel32.info_length == [
        ctypes.sizeof(win_job._JobObjectExtendedLimitInformation)
    ]
    assert _warnings(caplog) == []


def test_assignment_opens_the_child_and_closes_that_handle_again(
    fake_kernel32, caplog
) -> None:
    with caplog.at_level(logging.DEBUG, logger=win_job.__name__):
        job = win_job.ProcessJob()
        assert job.assign(4321) is True
    assert job.assigned is True
    # QUERY_LIMITED_INFORMATION is only for the exit-code check that tells a
    # nested-job refusal apart from a child that has already exited.
    assert fake_kernel32.access == [
        win_job._PROCESS_SET_QUOTA
        | win_job._PROCESS_TERMINATE
        | win_job._PROCESS_QUERY_LIMITED_INFORMATION
    ]
    # The handle opened for the assignment is handed straight back: one leaked
    # per probe would be a handle leak the size of the whole candidate list.
    assert fake_kernel32.closed == [777]
    job.close()
    assert fake_kernel32.closed == [777, fake_kernel32.job_handle]
    assert _warnings(caplog) == []


def test_child_handle_is_closed_even_when_the_assignment_is_refused(
    fake_kernel32, caplog
) -> None:
    fake_kernel32.assign_ok = False
    fake_kernel32.last_error = 1234
    with caplog.at_level(logging.DEBUG, logger=win_job.__name__):
        job = win_job.ProcessJob()
        assert job.assign(4321) is False
    assert job.assigned is False
    assert fake_kernel32.closed == [777]
    job.close()


@pytest.mark.parametrize("pid", [0, -5, 1.5, "123", None, True, 2**32, 2**40])
def test_an_impossible_pid_is_refused_without_raising(fake_kernel32, pid) -> None:
    """A pid above ``0xFFFFFFFF`` used to reach ctypes and raise ArgumentError.

    ``assign`` promises a bool; a value that cannot name a process is a
    degradation like any other, not an exception escaping into the probe.
    """
    job = win_job.ProcessJob()
    assert job.assign(pid) is False  # type: ignore[arg-type]
    # Only the job's own creation reached kernel32: no OpenProcess, no assign.
    assert fake_kernel32.access == []
    assert [call for call in fake_kernel32.calls if call[0] == "open"] == []
    job.close()


def test_close_is_idempotent_and_drops_the_handle(fake_kernel32) -> None:
    job = win_job.ProcessJob()
    job.assign(1)
    job.close()
    job.close()
    assert fake_kernel32.closed == [777, fake_kernel32.job_handle]
    assert job.available is False
    assert job.assigned is False


def test_a_job_that_cannot_be_created_is_reported_once(fake_kernel32, caplog) -> None:
    fake_kernel32.create_ok = False
    fake_kernel32.last_error = 5
    with caplog.at_level(logging.DEBUG, logger=win_job.__name__):
        for _ in range(3):
            assert win_job.ProcessJob().available is False
    assert len(_warnings(caplog)) == 1
    assert "job object" in _warnings(caplog)[0]
    # Reported once, but counted: the repeats stay at debug, so a degraded host
    # does not print a warning per probe.
    assert win_job._reported_problems["create"] == 3
    assert len(caplog.records) == 3


def test_a_refused_limit_returns_the_handle_immediately(fake_kernel32, caplog) -> None:
    """A job without the kill-on-close limit protects nothing, and would leak."""
    fake_kernel32.limits_ok = False
    fake_kernel32.last_error = 5
    with caplog.at_level(logging.DEBUG, logger=win_job.__name__):
        job = win_job.ProcessJob()
    assert job.available is False
    assert fake_kernel32.closed == [fake_kernel32.job_handle]
    assert "JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE" in _warnings(caplog)[0]


def test_a_nested_job_refusal_names_the_likely_cause(fake_kernel32, caplog) -> None:
    """The parent already being in a job is the usual real-world refusal."""
    fake_kernel32.assign_ok = False
    fake_kernel32.last_error = win_job._ERROR_ACCESS_DENIED
    with caplog.at_level(logging.DEBUG, logger=win_job.__name__):
        for _ in range(4):
            assert win_job.ProcessJob().assign(4321) is False
    assert len(_warnings(caplog)) == 1
    assert "already in another job" in _warnings(caplog)[0]
    assert win_job._reported_problems["nested"] == 4


def test_a_child_that_already_exited_is_not_mistaken_for_a_nested_job(
    fake_kernel32, caplog
) -> None:
    """Windows reports ERROR_ACCESS_DENIED for BOTH cases.

    Measured against the real API: assigning a process that has already exited
    returns ``assign=0, err=5`` — the same code a nested-job refusal gives. The
    old code therefore logged "already in another job" for every probe whose
    binary rejected its config and exited at once, and consumed the
    once-per-reason ``nested`` key, pushing a genuine nesting refusal down to
    DEBUG for the rest of the run.
    """
    fake_kernel32.assign_ok = False
    fake_kernel32.last_error = win_job._ERROR_ACCESS_DENIED
    fake_kernel32.exit_code = 3  # finished, with a real exit code
    with caplog.at_level(logging.DEBUG, logger=win_job.__name__):
        assert win_job.ProcessJob().assign(4321) is False
    assert _warnings(caplog) == []
    assert "already gone" in caplog.records[0].getMessage()
    assert "nested" not in win_job._reported_problems
    # The genuine nesting diagnosis still gets its own warning afterwards.
    fake_kernel32.exit_code = win_job._STILL_ACTIVE
    with caplog.at_level(logging.DEBUG, logger=win_job.__name__):
        assert win_job.ProcessJob().assign(4321) is False
    assert win_job._reported_problems["nested"] == 1
    assert any("already in another job" in message for message in _warnings(caplog))


def test_an_unexplained_refusal_is_reported_once_too(fake_kernel32, caplog) -> None:
    fake_kernel32.assign_ok = False
    fake_kernel32.last_error = 1234
    with caplog.at_level(logging.DEBUG, logger=win_job.__name__):
        for _ in range(2):
            assert win_job.ProcessJob().assign(4321) is False
    assert len(_warnings(caplog)) == 1
    assert "error 1234" in _warnings(caplog)[0]
    assert win_job._reported_problems["assign"] == 2


def test_a_child_that_already_exited_is_not_reported_as_a_gap(
    fake_kernel32, caplog
) -> None:
    """Nothing left to orphan: a binary that exits at once is not a warning."""
    fake_kernel32.open_ok = False
    fake_kernel32.last_error = win_job._ERROR_INVALID_PARAMETER
    with caplog.at_level(logging.DEBUG, logger=win_job.__name__):
        assert win_job.ProcessJob().assign(4321) is False
    assert _warnings(caplog) == []
    assert "already gone" in caplog.records[0].getMessage()
    assert caplog.records[0].levelname == "DEBUG"


def test_a_refused_assignment_leaves_the_probe_as_it_was(fake_kernel32, caplog) -> None:
    """Fail-safe: the caller keeps its own cleanup, and hears about it once."""
    fake_kernel32.assign_ok = False
    fake_kernel32.last_error = 5
    with caplog.at_level(logging.DEBUG, logger=win_job.__name__):
        job = win_job.ProcessJob()
        assert job.assign(4321) is False
    assert job.available is True
    assert job.assigned is False
    assert len(_warnings(caplog)) == 1
    job.close()


def test_without_a_windows_kernel32_the_helper_is_inert(monkeypatch, caplog) -> None:
    """Off Windows there is no job, and nothing to complain about."""
    cached = win_job._kernel32
    monkeypatch.delattr(ctypes, "WinDLL", raising=False)
    cached.cache_clear()
    try:
        with caplog.at_level(logging.DEBUG, logger=win_job.__name__):
            with win_job.ProcessJob() as job:
                assert job.available is False
                assert job.assign(4321) is False
        assert _warnings(caplog) == []
    finally:
        cached.cache_clear()


def test_assign_without_a_kernel32_binding_stays_inert(
    fake_kernel32, monkeypatch, caplog
) -> None:
    """Unreachable in production, but it must not raise or invent a failure."""
    job = win_job.ProcessJob()
    monkeypatch.setattr(win_job, "_kernel32", lambda: None)
    with caplog.at_level(logging.DEBUG, logger=win_job.__name__):
        assert job.assign(4321) is False
        job.close()
    assert _warnings(caplog) == []
    # Nothing was opened for the child, so nothing is owed for it.
    assert fake_kernel32.closed == []


# --------------------------------------------------------------------------
# The real mechanism, on Windows
# --------------------------------------------------------------------------


@_WINDOWS_ONLY
def test_a_real_job_object_is_created_and_released() -> None:
    """The one path no fake covers: kernel32 loaded for real, in this process.

    A real ``CreateJobObject``/``SetInformationJobObject`` pair is also the only
    end-to-end proof that the hand-declared structures are accepted by the
    kernel and not merely the right size — a rejected call would leave the job
    unavailable, and the ``KILL_ON_JOB_CLOSE`` flag is applied, not queried.
    """
    job = win_job.ProcessJob()
    assert job.available is True
    job.close()
    assert job.available is False


@_WINDOWS_ONLY
def test_closing_the_job_kills_the_child_and_nothing_else(tmp_path) -> None:
    """Normal cleanup: the owner hands the handle back and the OS does the kill.

    The child is a ``time.sleep(600)`` process, so "it is gone" can only be the
    job's doing: it had a pid of its own (the helper reported it) and no reason
    of its own to exit.
    """
    bystander = _start_sleeper()
    owner, pid_file = _start_helper(tmp_path, "close")
    try:
        child_pid = _await_helper_child(pid_file, owner)
        assert _wait_until_gone(child_pid) is True
        # Same executable, same name, not in the job: untouched. This is the
        # guard against a "safety net" that degrades into a name-based kill.
        assert _process_alive(bystander.pid) is True
    finally:
        _stop(owner)
        _stop(bystander)
        _kill_pid(int(pid_file.read_text(encoding="utf-8").split()[0]))


@_WINDOWS_ONLY
def test_child_dies_when_its_owner_is_killed_outright(tmp_path) -> None:
    """The regression: an interrupt that removes the parent leaves no child.

    ``Popen.kill()`` is ``TerminateProcess`` — the owner does not run a single
    cleanup line, exactly like a killed runner. Everything the old cleanup
    relied on (``terminate()``, the bounded wait, the port quarantine) never
    executes, so the job handle the kernel closes on the owner's behalf is the
    only thing that can end the child.
    """
    bystander = _start_sleeper()
    owner, pid_file = _start_helper(tmp_path, "hold")
    child_pid = 0
    try:
        child_pid = _await_helper_child(pid_file, owner)
        assert _process_alive(child_pid) is True
        assert _process_alive(bystander.pid) is True
        owner.kill()
        owner.wait(timeout=15)
        assert _wait_until_gone(child_pid) is True
        # The kill is scoped to the job, not to the image name.
        assert _process_alive(bystander.pid) is True
    finally:
        _stop(owner)
        _stop(bystander)
        _kill_pid(child_pid)


# --------------------------------------------------------------------------
# The probes: every path must hand the job handle back
# --------------------------------------------------------------------------


class _RecordingJob:
    """Stand-in for :class:`ProcessJob` that records what a probe asked of it."""

    created: list[_RecordingJob] = []

    def __init__(self) -> None:
        self.assigned: list[int] = []
        self.closes = 0
        _RecordingJob.created.append(self)

    def assign(self, pid: int) -> bool:
        self.assigned.append(pid)
        return True

    def close(self) -> None:
        self.closes += 1


class _DummyProc:
    """A spawned process that reacts to terminate/kill the way a real one does."""

    def __init__(self, pid: int = 4321) -> None:
        self.pid = pid
        self.returncode: int | None = None

    def terminate(self) -> None:
        self.returncode = 0

    def kill(self) -> None:
        self.returncode = -9

    async def wait(self) -> None:
        return None


def _install_recording_job(monkeypatch: pytest.MonkeyPatch, module) -> None:
    """Record the job lifecycle of a probe without touching the real Win32 API."""
    _RecordingJob.created = []
    monkeypatch.setattr(module, "ProcessJob", _RecordingJob)
    monkeypatch.setattr(module, "_free_local_port", lambda *a, **k: 18080)
    monkeypatch.setattr(module, "_wait_for_port", AsyncMock(return_value=True))
    monkeypatch.setattr(
        asyncio, "create_subprocess_exec", AsyncMock(return_value=_DummyProc())
    )


def _xray_cfg() -> Config:
    return Config(
        "vless",
        "93.184.216.34",
        443,
        "11111111-1111-4111-8111-111111111111",
        security="tls",
    )


def _singbox_cfg() -> Config:
    return Config("hysteria2", "93.184.216.34", 443, "secret")


def _one_job() -> _RecordingJob:
    assert len(_RecordingJob.created) == 1, _RecordingJob.created
    return _RecordingJob.created[0]


async def test_xray_probe_joins_the_child_and_closes_the_job(monkeypatch) -> None:
    _install_recording_job(monkeypatch, xp)
    monkeypatch.setattr(xp, "_https_probe_response", AsyncMock(return_value=(204, "")))
    assert await xp.xray_probe_check(_xray_cfg(), xray_path="/x") is not None
    assert _one_job().assigned == [4321]
    assert _one_job().closes == 1


async def test_singbox_probe_joins_the_child_and_closes_the_job(monkeypatch) -> None:
    _install_recording_job(monkeypatch, sb)
    monkeypatch.setattr(sb, "_https_probe_response", AsyncMock(return_value=(204, "")))
    assert await sb.singbox_probe_check(_singbox_cfg(), singbox_path="/x") is not None
    assert _one_job().assigned == [4321]
    assert _one_job().closes == 1


@pytest.mark.parametrize("engine", ["xray", "singbox"])
@pytest.mark.parametrize(
    ("responses", "expected"),
    [
        ([(200, ""), (None, ""), (204, "")], True),
        ([(200, ""), (None, ""), (None, "")], None),
        ([(None, "")], False),
    ],
)
async def test_transfer_reconnect_uses_the_same_tunnel(
    monkeypatch: pytest.MonkeyPatch,
    engine: str,
    responses: list[tuple[int | None, str]],
    expected: bool | None,
) -> None:
    from src.validators.transfer_probe import (
        RECONNECT_FALLBACK_URL,
        RECONNECT_PROBE_URL,
        TRANSFER_PROBE_URL,
    )

    _install_recording_job(monkeypatch, xp if engine == "xray" else sb)
    probe = AsyncMock(side_effect=responses)
    monkeypatch.setattr(xp, "_https_probe_response", probe)
    monkeypatch.setattr(sb, "_https_probe_response", probe)
    targets = [TRANSFER_PROBE_URL, RECONNECT_PROBE_URL]
    settings = {"probe_urls": targets, "min_probe_successes": 2, "timeout": 1.0}

    async def check() -> float | None:
        if engine == "xray":
            return await xp.xray_probe_check(_xray_cfg(), xray_path="/x", **settings)
        return await sb.singbox_probe_check(
            _singbox_cfg(), singbox_path="/x", **settings
        )

    if expected is None:
        with pytest.raises(xp._TransferReconnectError):
            await check()
    else:
        assert (await check() is not None) is expected

    requests = [call.kwargs for call in probe.await_args_list]
    assert [request["probe_url"] for request in requests] == [
        *targets,
        RECONNECT_FALLBACK_URL,
    ][: len(responses)]
    assert requests[0]["strict_reconnect"] is False
    assert all(request["strict_reconnect"] for request in requests[1:])
    assert {request["socks_port"] for request in requests} == {18080}
    assert _one_job().closes == 1


async def test_probe_closes_the_job_when_the_child_cannot_start(monkeypatch) -> None:
    _install_recording_job(monkeypatch, xp)
    monkeypatch.setattr(
        asyncio, "create_subprocess_exec", AsyncMock(side_effect=OSError("nope"))
    )
    with pytest.raises(xp._NoVerdictError):
        await xp.xray_probe_check(_xray_cfg(), xray_path="/x")
    assert _one_job().assigned == []
    assert _one_job().closes == 1


async def test_probe_closes_the_job_when_the_probe_raises(monkeypatch) -> None:
    _install_recording_job(monkeypatch, sb)
    monkeypatch.setattr(
        sb, "_https_probe_response", AsyncMock(side_effect=RuntimeError("boom"))
    )
    with pytest.raises(RuntimeError):
        await sb.singbox_probe_check(_singbox_cfg(), singbox_path="/x")
    assert _one_job().closes == 1


async def test_probe_closes_the_job_when_the_probe_is_cancelled(monkeypatch) -> None:
    """An interrupt mid-probe must not leave the job handle open.

    The cancellation is delivered from inside the probe body rather than by
    cancelling the test's own task, so the probe really gets through the spawn
    and is really holding a job when the cancellation lands.
    """
    _install_recording_job(monkeypatch, xp)
    pending: dict[str, asyncio.Task[float | None]] = {}

    async def _cancelling_probe(**_kwargs: object) -> tuple[int | None, str]:
        pending["task"].cancel()
        await asyncio.sleep(0)
        raise AssertionError("the cancellation should have landed")

    monkeypatch.setattr(xp, "_https_probe_response", _cancelling_probe)
    task = asyncio.create_task(xp.xray_probe_check(_xray_cfg(), xray_path="/x"))
    pending["task"] = task
    with pytest.raises(asyncio.CancelledError):
        await task
    assert _one_job().assigned == [4321]
    assert _one_job().closes == 1


def test_attach_tolerates_a_process_without_a_pid() -> None:
    """A test double is left unprotected rather than reported as a gap."""

    class _NoPid:
        pass

    job = _RecordingJob()
    xp._attach_probe_to_job(job, _NoPid())  # type: ignore[arg-type]
    assert job.assigned == []
    assert job.closes == 0
