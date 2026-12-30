"""Path sanitization helpers for safe file I/O.

All file-writing and file-reading paths in the pipeline should be resolved
through :func:`resolve_safe_output_path` before touching disk. The helpers
guard against path-traversal via ``..`` and against absolute paths that escape
the configured base directory.
"""

from __future__ import annotations

import contextlib
import logging
import os
import sys
import tempfile
import time
from collections.abc import Iterator
from functools import lru_cache
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

_HISTORY_LOCK_TIMEOUT_SECONDS = 10.0
_HISTORY_LOCK_POLL_SECONDS = 0.05


@contextlib.contextmanager
def history_file_lock(target: Path) -> Iterator[None]:
    """Best-effort advisory lock for a run-history JSON file next to *target*.

    A full run and an hourly fast-track can both append to the same history
    file (the Actions cache hands the same file to consecutive runs); without
    a lock the second writer's read-modify-write silently dropped the first
    writer's entries.

    Best effort: if the lock file cannot be created or the lock cannot be
    acquired in time, the caller proceeds unlocked — a rare lost entry is
    preferable to a lost history write. Callers doing read-modify-write
    should still re-read the file *inside* the lock and merge, because the
    lock only serializes the write itself.
    """
    lock_path = target.with_name(target.name + ".lock")
    with contextlib.ExitStack() as stack:
        try:
            fh = stack.enter_context(open(lock_path, "a+"))
        except OSError:
            yield
            return
        if sys.platform == "win32":  # pragma: no cover — Windows-only (msvcrt)
            import msvcrt

            deadline = time.monotonic() + _HISTORY_LOCK_TIMEOUT_SECONDS
            locked = False
            while True:
                try:
                    fh.seek(0)
                    msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
                    locked = True
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        logger.warning(
                            "History lock %s busy for %.1fs — proceeding "
                            "unlocked (a concurrent writer may race).",
                            lock_path,
                            _HISTORY_LOCK_TIMEOUT_SECONDS,
                        )
                        break
                    time.sleep(_HISTORY_LOCK_POLL_SECONDS)
            try:
                yield
            finally:
                if locked:
                    with contextlib.suppress(OSError):
                        fh.seek(0)
                        msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
        else:  # pragma: no cover — POSIX-only branch, unexercised on Windows
            import fcntl

            deadline = time.monotonic() + _HISTORY_LOCK_TIMEOUT_SECONDS
            locked = False
            while True:
                try:
                    fcntl.flock(
                        fh.fileno(),
                        fcntl.LOCK_EX | fcntl.LOCK_NB,
                    )
                    locked = True
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        logger.warning(
                            "History lock %s busy for %.1fs — proceeding "
                            "unlocked (a concurrent writer may race).",
                            lock_path,
                            _HISTORY_LOCK_TIMEOUT_SECONDS,
                        )
                        break
                    time.sleep(_HISTORY_LOCK_POLL_SECONDS)
            try:
                yield
            finally:
                if locked:
                    with contextlib.suppress(OSError):
                        fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


@lru_cache(maxsize=64)
def _walk_for_anchor(anchor: str, cwd: str | None = None) -> Path:
    """Walk up from the selected CWD looking for *anchor* (cached)."""
    start = Path(cwd).resolve() if cwd is not None else Path.cwd().resolve()
    for parent in [start, *start.parents]:
        if (parent / anchor).exists():
            return parent
    logger.warning(
        "Could not locate project root (%s not found); using %s as base.",
        anchor,
        start,
    )
    return start


def _find_project_root(anchor: str = "pyproject.toml") -> Path:
    """Return the project root selected by the environment and anchor."""
    override = os.environ.get("VPNPARSER_PROJECT_ROOT") or ""
    if override.strip():
        candidate = Path(override.strip()).expanduser().resolve()
        if candidate.is_dir():
            return candidate
        logger.warning(
            "VPNPARSER_PROJECT_ROOT=%r is not a directory; ignoring.",
            override.strip(),
        )
    return _walk_for_anchor(anchor, str(Path.cwd()))


def project_root(anchor: str = "pyproject.toml") -> Path:
    """Return the single project-root resolver result."""
    override = os.environ.get("VPNPARSER_PROJECT_ROOT") or ""
    if override.strip():
        candidate = Path(override.strip()).expanduser().resolve()
        if candidate.is_dir():
            return candidate
    return _find_project_root(anchor)


def resolve_project_root(anchor: str = "pyproject.toml") -> Path:
    """Return the project root selected by :func:`project_root`."""
    return project_root(anchor)


def resolve_project_path(
    path: str | Path,
    *,
    base_dir: str | Path | None = None,
    must_exist: bool = False,
    strict: bool = False,
) -> Path:
    """Resolve an operator or configuration path to an absolute path."""
    if not isinstance(path, (str, Path)):
        raise TypeError("path must be a string or pathlib.Path")
    raw_text = str(path).strip()
    if not raw_text:
        raise ValueError("path must not be empty")
    raw = Path(raw_text).expanduser()
    if any(part == ".." for part in raw.parts):
        raise ValueError(f"unsafe path contains '..' component: {path!r}")

    base = (
        Path(base_dir).expanduser().resolve()
        if base_dir is not None
        else project_root()
    )
    if raw.is_absolute():
        resolved = raw.resolve()
        if strict:
            return resolve_safe_output_path(
                resolved,
                base,
                must_exist=must_exist,
                strict=True,
            )
        try:
            resolved.relative_to(base.resolve())
        except ValueError:
            logger.warning(
                "absolute project path %r is outside base directory %s — allowed "
                "explicitly; ensure caller is trusted.",
                path,
                base,
            )
    else:
        resolved = resolve_safe_output_path(
            raw,
            base,
            must_exist=must_exist,
            strict=True,
        )

    if must_exist and not resolved.is_file():
        raise FileNotFoundError(f"required file does not exist: {resolved}")
    return resolved


def resolve_safe_output_path(
    path: str | Path,
    base_dir: str | Path | None = None,
    *,
    must_exist: bool = False,
    strict: bool = False,
) -> Path:
    """Resolve ``path`` and verify it stays within ``base_dir``.

    The function rejects:

    - Paths that contain ``..`` components (explicit traversal attempts).
    - *Relative* paths that resolve outside ``base_dir`` (e.g. through a
      symlink or a directory junction).

    An *absolute* path pointing outside ``base_dir`` is only rejected when
    ``strict=True``; by default it is accepted with a warning, because the
    test suite and several call sites legitimately pass absolute paths
    (pytest ``tmp_path``, operator-supplied output locations).

    Relative paths are resolved relative to ``base_dir``. The returned path
    is the absolute, resolved path.

    Args:
        path: Target file path (absolute or relative).
        base_dir: Directory that the resolved path must not escape.
            When ``None``, the project root is used (looked up by walking
            upward from the current directory for ``pyproject.toml``).
        must_exist: If ``True``, raise when the target does not exist.
        strict: If ``True``, an absolute path outside ``base_dir`` raises
            instead of being allowed with a warning. Use it for paths that
            come from untrusted config.

    Returns:
        Absolute :class:`pathlib.Path`. It is inside ``base_dir`` unless the
        caller passed an absolute path outside it with ``strict=False``.

    Raises:
        ValueError: If the path contains ``..``, if a relative path escapes
            ``base_dir``, or if ``strict=True`` and an absolute path escapes
            ``base_dir``.
        FileNotFoundError: If ``must_exist=True`` and the target is missing.
    """
    if not isinstance(path, (str, Path)):
        raise TypeError("path must be a string or pathlib.Path")
    if not str(path).strip():
        # An empty/whitespace path resolved to ``base_dir`` itself: settings
        # validation accepted it as "inside the project" and
        # ``write_text_atomic`` then failed with PermissionError replacing a
        # directory (or, worse, wrote nothing while reporting success).
        # ``resolve_project_path`` already refuses this input.
        raise ValueError("path must not be empty")

    if base_dir is None:
        base_dir = project_root("pyproject.toml")

    base = Path(base_dir).resolve()
    # ``expanduser`` is what ``resolve_project_path`` (and therefore the
    # runner's writer) does. Without it here, "~/out.txt" validated as a path
    # INSIDE the project ("<base>/~/out.txt") while the writer expanded the
    # tilde and wrote to the home directory — the containment check proving
    # nothing about the file that was actually written.
    raw = Path(str(path).strip()).expanduser()

    # Reject explicit traversal segments before resolving.
    if any(part == ".." for part in raw.parts):
        raise ValueError(f"unsafe path contains '..' component: {path!r}")

    # Resolve relative paths against base_dir; absolute paths are left as-is
    # by resolve() and then checked against base_dir below.
    resolved = (base / raw).resolve() if not raw.is_absolute() else raw.resolve()

    # Enforce containment for relative paths (the production case: settings
    # only ever hold project-relative output paths).  For *absolute* paths
    # (used by tests pointing at the pytest tmp_path) we only log a warning
    # instead of raising — the `..` guard above is the primary traversal
    # defence, and absolute paths are explicit caller choices.  Callers that
    # do not trust the path pass strict=True to get the strong guarantee.
    try:
        resolved.relative_to(base)
    except ValueError:
        if not raw.is_absolute() or strict:
            raise ValueError(f"path escapes base directory {base}: {path!r}") from None
        logger.warning(
            "absolute output path %r is outside base directory %s — allowed "
            "explicitly; ensure caller is trusted.",
            path,
            base,
        )

    if must_exist and not resolved.exists():
        raise FileNotFoundError(f"required path does not exist: {resolved}")

    return resolved


def _ntfs_canonical(path: Path) -> str:
    """Canonical, case-folded spelling of *path* for COLLISION detection only.

    NTFS (and the Windows API generally) treats a trailing space or dot as
    insignificant and compares names case-insensitively, so
    ``output/subscription.txt `` and ``output/subscription.txt`` are ONE file.
    ``Path.resolve()`` only normalizes that when the file already exists, so on
    a clean tree the settings collision check saw two different strings and let
    a second artifact silently overwrite the first — the exact failure
    ``_reject_output_path_collisions`` exists to prevent.

    Off Windows the filesystem is case-sensitive, so the path is returned
    unchanged there: folding case would report a false collision between two
    genuinely distinct files.
    """
    text = str(path)
    if os.name != "nt":
        return text
    return text.rstrip(" .").casefold()


def resolve_safe_config_path(
    path: str | Path,
    base_dir: str | Path | None = None,
    *,
    must_exist: bool = False,
) -> Path:
    """Resolve a path originating in configuration with strict containment."""
    return resolve_safe_output_path(
        path,
        base_dir,
        must_exist=must_exist,
        strict=True,
    )


def validate_safe_output_path(
    path: str | Path,
    base_dir: str | Path | None = None,
    *,
    must_exist: bool = False,
    strict: bool = False,
) -> bool:
    """Return ``True`` if ``path`` is safe, ``False`` otherwise.

    This is the non-raising counterpart of
    :func:`resolve_safe_output_path`, and it accepts exactly the same paths:
    with ``strict=False`` (the default) an *absolute* path outside
    ``base_dir`` is reported as safe — only ``..`` components and escaping
    *relative* paths are rejected. Pass ``strict=True`` to also reject
    absolute paths that leave ``base_dir``. Logs a warning on rejection.
    """
    try:
        resolve_safe_output_path(path, base_dir, must_exist=must_exist, strict=strict)
        return True
    except (ValueError, FileNotFoundError, TypeError) as exc:
        logger.warning("Rejected unsafe path %r: %s", path, exc)
        return False


def safe_open(
    path: str | Path,
    mode: str = "r",
    base_dir: str | Path | None = None,
    *,
    strict: bool = False,
    **kwargs: Any,
) -> Any:
    """Open a file after validating that it stays inside ``base_dir``.

    Args:
        path: Target file path (absolute or relative).
        base_dir: Directory the resolved path must not escape.
        strict: Forwarded to :func:`resolve_safe_output_path` — ``True`` also
            rejects *absolute* paths outside ``base_dir``. Without it the
            strict mode would be unreachable for callers that open through
            this helper.
        **kwargs: Passed to :meth:`pathlib.Path.open` (encoding, newline, ...).

    Returns:
        A file-like object. The caller is responsible for closing it.
    """
    resolved = resolve_safe_output_path(
        path,
        base_dir,
        must_exist="r" in mode,
        strict=strict,
    )
    return resolved.open(mode=mode, **kwargs)


def write_text_atomic(
    path: str | Path,
    content: str,
    *,
    encoding: str = "utf-8",
    base_dir: str | Path | None = None,
    strict: bool = False,
) -> None:
    """Write *content* to *path* atomically (temp file + ``os.replace``).

    A direct ``Path.write_text`` can leave a truncated file when the process
    dies mid-write; the state files the pipeline commits to the repository
    (run summary, health history) are read back by the next run and by CI
    tooling, so they must never be seen half-written. The target is replaced
    only after the full payload reached disk, mirroring
    ``HealthHistory.save`` / ``ProxyHealthHistory.save``. Parent directories
    are created on demand.

    Raises:
        OSError: If the write fails; the temp file is cleaned up.
        BaseException: Whatever the write raised, re-raised unchanged — the
            temp file is cleaned up for *every* exception, including
            ``KeyboardInterrupt``/``CancelledError``, so a cancelled write
            never leaves a ``.tmp`` sibling behind for the next run to trip
            over.
    """
    # Enforce the same containment rules as every other writer: reject path
    # traversal ('..') and relative paths that escape the base directory.
    # Absolute paths outside the base are allowed with a warning (operator-
    # supplied output locations, pytest tmp_path), matching resolve_safe_output_path.
    target = resolve_safe_output_path(path, base_dir, strict=strict)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=target.parent, suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding=encoding, newline="") as fh:
            fh.write(content)
            # os.replace only orders the rename against other processes; on a
            # power loss / kill -9 the file data may not have hit the disk
            # yet, leaving an empty or truncated target behind (this is how
            # accumulated health-history bans would be silently lost).
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, str(target))
    except BaseException:
        # BaseException, not Exception: a Ctrl-C or a cancelled task arriving
        # between mkstemp and os.replace is exactly the case the temp file
        # exists for, and `except Exception` let the .tmp survive it.
        with contextlib.suppress(Exception):
            os.unlink(tmp)
        raise
