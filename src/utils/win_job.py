"""Windows Job Objects: a probe child cannot outlive an interrupted run.

A probe child (``xray.exe`` / ``sing-box.exe``) survives a run that is stopped
from the outside. ``terminate()``, ``kill()``, the bounded wait and the port
quarantine all live in the *parent*, and an interrupt that never gives the
parent a chance to run them — ``Ctrl-C`` in the wrong place, a closed console,
``taskkill /F`` on the runner — leaves the child running and still holding the
SOCKS port it was bound to. The evidence is concrete: interrupting
``python -m src.main --run`` left 23 ``xray.exe`` children alive after the
parent python had been killed.

Windows has the OS-level answer. Assign a process to a **job object** whose
limits include ``JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE``: when the last handle to
that job is closed — including the implicit close the kernel performs while
tearing down the owning process — every process in the job is terminated. The
parent then does not have to run any code for its children to die, and the
kill covers descendants too, not just the process that was assigned.

This is a **last-resort safety net**, never a replacement for the explicit
``terminate`` -> ``wait`` -> ``kill`` -> quarantine sequence in
:mod:`src.validators.xray_probe`. That sequence decides a probe's outcome
promptly, observably and port-safely while the parent is still alive; the job
only covers the window in which the parent is already gone and cannot say
anything at all.

Everything here is fail-safe. A job object that cannot be created, or an
assignment Windows refuses, leaves the caller exactly where it was — the
explicit cleanup still runs, and the child is still an ordinary process whose
only parent-side protection is that cleanup. Such a failure is reported ONCE per
reason and not once per probe: a degraded safety net on a host where the
explicit cleanup is what works anyway must not drown the run log.

Non-Windows platforms have no equivalent in the stdlib, so :class:`ProcessJob`
is an inert no-op there and probe behaviour is exactly what it always was. The
module still imports everywhere (the kernel32 entry points are resolved through
``getattr``, never at import time) because ``src`` runs on Linux CI too.
"""

from __future__ import annotations

import ctypes
import functools
import logging
import sys
from typing import Any

logger = logging.getLogger(__name__)

#: ``JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`` (winbase.h): terminate every process
#: in the job when the last handle to it is closed. This is the whole point of
#: the job — the limit is set, not queried.
_JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
#: ``JobObjectExtendedLimitInformation`` (winbase.h), the only
#: ``JOBOBJECTINFOCLASS`` that carries ``LimitFlags``.
_JOB_OBJECT_EXTENDED_LIMIT_INFORMATION = 9
#: The access rights ``AssignProcessToJobObject`` needs on the target process
#: (winbase.h). ``PROCESS_TERMINATE`` is not for the kill — it is part of the
#: documented requirement of the assignment itself.
_PROCESS_TERMINATE = 0x0001
_PROCESS_SET_QUOTA = 0x0100
#: Needed only to ask whether the child is still running after a refused
#: assignment — see :func:`_assign_pid`. Asking is the only way to tell a
#: genuine nested-job refusal from a child that had already exited, because
#: Windows reports BOTH as ``ERROR_ACCESS_DENIED``.
_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
#: ``STILL_ACTIVE`` (winbase.h): the exit code ``GetExitCodeProcess`` reports
#: for a process that has not finished. Any other code means it has.
_STILL_ACTIVE = 259
#: Win32 error codes worth telling apart. Only the ones that change what the
#: operator should think are named; the rest stay in the logged number.
#: ``ERROR_ACCESS_DENIED`` is what a nested-job refusal reports — AND what
#: assigning a process that has already exited reports, which is why the exit
#: code is read before that diagnosis is made.
_ERROR_ACCESS_DENIED = 5
#: ``ERROR_INVALID_PARAMETER`` is what opening a process that no longer exists
#: at all reports — the case where there is nothing left to protect.
_ERROR_INVALID_PARAMETER = 87


class _IoCounters(ctypes.Structure):
    """``IO_COUNTERS`` (winbase.h), all members 64-bit."""

    _fields_ = [
        ("ReadOperationCount", ctypes.c_uint64),
        ("WriteOperationCount", ctypes.c_uint64),
        ("OtherOperationCount", ctypes.c_uint64),
        ("ReadTransferCount", ctypes.c_uint64),
        ("WriteTransferCount", ctypes.c_uint64),
        ("OtherTransferCount", ctypes.c_uint64),
    ]


class _JobObjectBasicLimitInformation(ctypes.Structure):
    """``JOBOBJECT_BASIC_LIMIT_INFORMATION`` (winbase.h).

    Every field type is spelled out in a fixed width instead of taken from
    ``ctypes.wintypes``: those aliases are platform-sized (``DWORD`` is
    ``c_ulong`` — 4 bytes on Windows, 8 on a 64-bit LP64 interpreter) and the
    module does not even import off Windows, so a declaration copied from
    ``wintypes`` could not be checked anywhere it is wrong. A hand-rolled
    declaration is only worth having if its size is verifiable, which is what
    ``tests/test_win_job.py`` does against the C layout.
    """

    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_int64),
        ("PerJobUserTimeLimit", ctypes.c_int64),
        ("LimitFlags", ctypes.c_uint32),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", ctypes.c_uint32),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", ctypes.c_uint32),
        ("SchedulingClass", ctypes.c_uint32),
    ]


class _JobObjectExtendedLimitInformation(ctypes.Structure):
    """``JOBOBJECT_EXTENDED_LIMIT_INFORMATION`` (winbase.h)."""

    _fields_ = [
        ("BasicLimitInformation", _JobObjectBasicLimitInformation),
        ("IoInfo", _IoCounters),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


#: Reasons already reported in this process, with how many probes hit them. A
#: dict rather than a counter so the once-per-reason logging needs no ``global``
#: statement, and so a *new* reason still gets its own line. Keyed by the reason
#: itself, not by the error number, because one operator fix (a nesting policy,
#: a job-object policy) tends to produce one stable error.
_reported_problems: dict[str, int] = {}


def _note_problem(reason: str, message: str) -> None:
    """Report a degraded Windows job guarantee once, then stay at debug level.

    A run can spawn thousands of probes; one unassignable child must not turn
    into thousands of identical warnings. The counter is what makes the "again"
    lines cheap rather than repeated.
    """
    count = _reported_problems.get(reason, 0)
    _reported_problems[reason] = count + 1
    if count:
        logger.debug("%s (already reported; %d time(s) so far)", message, count + 1)
        return
    logger.warning(
        "%s Probes keep their explicit terminate/kill cleanup, but an "
        "interrupted run can still leave the child behind.",
        message,
    )


def job_objects_available() -> bool:
    """Whether this platform can put a child in a kill-on-close job.

    ``False`` off Windows, where the stdlib has no equivalent and probe
    cleanup is the explicit terminate/kill/quarantine sequence alone — the same
    path that runs on Windows whenever a job object is unavailable.

    The ``ctypes.WinDLL`` probe is what makes this agree with
    :class:`ProcessJob`: on a Windows interpreter where the binding is missing,
    ``sys.platform`` still says ``"win32"`` while every job is inert, so a
    platform-only answer reported a guarantee the process could not deliver.
    """
    return sys.platform == "win32" and getattr(ctypes, "WinDLL", None) is not None


@functools.cache
def _kernel32() -> Any:
    """The ``kernel32`` entry points, or ``None`` where there are none.

    Resolved through ``getattr`` rather than ``ctypes.WinDLL`` because that
    attribute does not exist off Windows and this module has to import (and
    type-check) everywhere. Cached: a probe builds a job per child, and this is
    a ``LoadLibrary`` call. ``Any`` rather than a hand-written protocol
    because the win32 entry points have no signature stubs to bind to.
    """
    loader = getattr(ctypes, "WinDLL", None)
    if loader is None:
        return None
    # No use_last_error: the Win32 last error is read back through
    # kernel32.GetLastError(), which keeps this module free of the
    # platform-guarded ctypes.get_last_error and stays correct because
    # ctypes saves/restores the thread's last error around every call.
    return loader("kernel32")


def _open_job_handle() -> int | None:
    """Create one unnamed kill-on-close job, or ``None`` if there is none.

    The name is deliberately left unset: ``CreateJobObjectW`` FAILS with
    ``ERROR_ALREADY_EXISTS`` when a job of that name is already live, and
    probes run concurrently — a fixed name would leave every probe but the
    first one without a job, i.e. the safety net switched off for most of a
    run.
    """
    kernel32 = _kernel32()
    if kernel32 is None:
        return None
    handle = kernel32.CreateJobObjectW(None, None)
    if not handle:
        _note_problem(
            "create",
            "Windows refused to create a job object for probe children "
            f"(error {kernel32.GetLastError()}).",
        )
        return None
    info = _JobObjectExtendedLimitInformation()
    info.BasicLimitInformation.LimitFlags = _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    applied = kernel32.SetInformationJobObject(
        handle,
        _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
        ctypes.byref(info),
        ctypes.sizeof(info),
    )
    if not applied:
        # A job without the kill-on-close limit protects nothing, and the
        # handle would sit open for the rest of the process: hand it straight
        # back.
        kernel32.CloseHandle(handle)
        _note_problem(
            "limits",
            "Windows refused JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE on a new job "
            f"object (error {kernel32.GetLastError()}).",
        )
        return None
    return int(handle)


def _assign_pid(job_handle: int, pid: int) -> tuple[bool, int | None]:
    """Put *pid* into *job_handle*; return ``(assigned, win32_error)``.

    ``win32_error`` is ``None`` when nothing was even attempted — there is no
    kernel32 binding, which a job handle in hand makes unreachable — so the
    caller can stay quiet instead of reporting a failure it never made.

    The child is opened by pid for the assignment: the probe never owned a
    handle to it otherwise (asyncio keeps its own, private, one), and the
    access rights below are exactly what ``AssignProcessToJobObject`` requires
    plus ``PROCESS_QUERY_LIMITED_INFORMATION`` for the exit-code check below.
    That handle is closed on every path — one leaked per probe would be a
    process-handle leak the size of the whole candidate list.

    A refused assignment is diagnosed against the child's exit code, because
    Windows reports ``ERROR_ACCESS_DENIED`` for two completely different
    situations: a process already in a job that forbids nesting, and a process
    that has *exited*. Only the first is a degraded safety net worth warning
    about; the second has nothing left to orphan. Assignment fails with
    ``ERROR_ACCESS_DENIED`` almost immediately once the child is gone (a binary
    that rejects its config and exits at once — the common case for a bad
    probe), so without this check every such probe logged a false "already in
    another job" warning AND consumed the once-per-reason ``nested`` key, which
    then pushed the genuine nesting refusal down to ``DEBUG`` for the rest of
    the run. An exited child is reported as ``_ERROR_INVALID_PARAMETER``, the
    same "nothing to protect" answer an already-vanished pid gets from
    ``OpenProcess``.
    """
    kernel32 = _kernel32()
    if kernel32 is None:
        return (False, None)
    access = _PROCESS_SET_QUOTA | _PROCESS_TERMINATE
    process = kernel32.OpenProcess(
        access | _PROCESS_QUERY_LIMITED_INFORMATION, False, pid
    )
    if not process:
        # A process that has already exited can still be opened while it is a
        # zombie; a pid Windows no longer knows at all fails here with 87.
        return (False, int(kernel32.GetLastError()))
    try:
        if kernel32.AssignProcessToJobObject(job_handle, process):
            return (True, 0)
        # Read the error before the CloseHandle below overwrites it.
        error = int(kernel32.GetLastError())
        if error == _ERROR_ACCESS_DENIED and _has_exited(kernel32, process):
            return (False, _ERROR_INVALID_PARAMETER)
        return (False, error)
    finally:
        kernel32.CloseHandle(process)


def _has_exited(kernel32: Any, process: int) -> bool:
    """Whether *process* (an open handle) has finished.

    ``GetExitCodeProcess`` reports ``STILL_ACTIVE`` for a running process and
    its real exit code otherwise. A failed call is treated as "not exited": a
    diagnosis this function cannot make must fall back to the previous
    behaviour (report the refused assignment), never invent a reassuring one.
    """
    code = ctypes.c_ulong()
    if not kernel32.GetExitCodeProcess(process, ctypes.byref(code)):
        return False
    return code.value != _STILL_ACTIVE


class ProcessJob:
    """A job object whose members are killed when the last handle to it closes.

    Windows-only, and an inert no-op everywhere else. The lifecycle is one
    handle, and the handle is the guarantee: create it, assign the child, and
    let :meth:`close` return it. On Windows the child is then dead by the time
    ``close()`` returns even if the caller never got to signal it, because
    ``close`` is the kill.

    Usable as a context manager so a handle cannot outlive the block::

        with ProcessJob() as job:
            proc = await asyncio.create_subprocess_exec(...)
            job.assign(proc.pid)
            ...                                     # probe work
        # <- any child still in the job is terminated here

    Not thread-safe, and not meant to be: one job per spawned child, owned by
    the code path that spawned it.
    """

    __slots__ = ("_assigned", "_handle")

    def __init__(self) -> None:
        self._handle: int | None = _open_job_handle()
        self._assigned: bool = False

    @property
    def available(self) -> bool:
        """Whether this instance holds a job object at all."""
        return self._handle is not None

    @property
    def assigned(self) -> bool:
        """Whether a child has been put in the job and is still covered."""
        return self._assigned

    def assign(self, pid: int) -> bool:
        """Put the process *pid* in this job; ``True`` when it is covered.

        ``False`` is a degradation, never an error: the process keeps running
        with exactly the protection it had before, and the caller's own
        terminate/kill/quarantine cleanup remains the thing that decides
        whether the child is gone. It is reported once per reason, so a host
        where this always fails says so once instead of once per probe.
        """
        handle = self._handle
        if handle is None:
            return False
        # A pid is a DWORD: anything above ``0xFFFFFFFF`` cannot name a process,
        # and passing it to the Win32 call raised ArgumentError from ctypes
        # ("int too long to convert") instead of the documented ``False``.
        if (
            not isinstance(pid, int)
            or isinstance(pid, bool)
            or pid <= 0
            or pid > 0xFFFFFFFF
        ):
            return False
        assigned, error = _assign_pid(handle, pid)
        if assigned:
            self._assigned = True
            return True
        if error is None:
            return False
        if error == _ERROR_INVALID_PARAMETER:
            # The child was already gone by the time it could be reached (a
            # binary that refuses its config and exits at once). There is
            # nothing to orphan, so this is not the degradation it looks like.
            logger.debug(
                "Probe child %d was already gone before it could be put in a "
                "kill-on-close job.",
                pid,
            )
            return False
        if error == _ERROR_ACCESS_DENIED:
            _note_problem(
                "nested",
                f"Windows refused to put probe child {pid} in a kill-on-close "
                "job (error 5). The usual cause is a child that is already in "
                "another job which does not allow nesting — a runner or shell "
                "that puts this process in its own job object.",
            )
            return False
        _note_problem(
            "assign",
            f"Windows refused to put probe child {pid} in a kill-on-close job "
            f"(error {error}).",
        )
        return False

    def close(self) -> None:
        """Close the job handle, terminating everything still in the job.

        Idempotent, and safe to call when no job was ever created. Callers
        should have finished their explicit cleanup first: this is the net
        under it, not a substitute for it.
        """
        handle, self._handle = self._handle, None
        self._assigned = False
        if handle is None:
            return
        kernel32 = _kernel32()
        if kernel32 is None:  # pragma: no cover - a handle implies Windows
            return
        kernel32.CloseHandle(handle)

    def __enter__(self) -> ProcessJob:
        return self

    def __exit__(self, *_exc_info: object) -> None:
        self.close()
