"""Shared harness for the functional proofs under ``tools/``.

Every script here is a *proof*: it drives real code and asserts on the result,
so "it printed PASS" has to mean something. Three properties were missing, and
all three let a broken proof stay green:

* **nothing ran the tools in CI.** A tool that could not import ``src`` from a
  fresh clone, or that started depending on the network, was discovered by the
  next human who ran it.
* **the network was never blocked.** Every proof mocks what it cannot reach, so
  an unmocked dial either failed for an unrelated reason or — worse — quietly
  reached the internet and made the proof depend on a third party.
* **warnings were invisible.** ``chk_run.py`` and ``e2e_run.py`` printed
  ``Whitelist balance: ... shortfall unfilled`` and ``chk_xray.py`` printed the
  SSRF guard's refusal, and still exited 0. A guard firing is information; a
  guard firing *unexpectedly* is a broken fixture, and neither was distinguishable
  from a passing run.

``--offline`` makes all three explicit. It installs a hard block on name
resolution and outbound connects, captures every ``WARNING`` and above that
``src`` logs, and turns either of the following into a non-zero exit:

* an unexpected warning — anything the tool did not register with
  :meth:`Session.expect_warning`, or
* a network call of any kind.

:meth:`Session.expect_warning` is deliberately two-way: it registers a warning
the proof *deliberately provokes* (``chk_xray.py`` proves the SSRF guard
refuses a loopback probe) and fails the run if that warning stops being logged,
so registering an expectation can never quietly disarm the gate.

Live behaviour is unchanged: without ``--offline`` the harness only owns the
scratch directory lifecycle and the argument parsing, and every log line goes
to stderr as before.
"""

from __future__ import annotations

import argparse
import ipaddress
import logging
import shutil
import socket
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


class NetworkBlockedError(RuntimeError):
    """A blocked network call was attempted while ``--offline`` was in force."""


#: The session the currently installed block reports to. One proof runs at a
#: time per process, and the block is installed as a class, so the violations
#: cannot be carried on an instance without threading a handle into every
#: ``socket.socket`` call site.
_ACTIVE: list[Session] = []


def _active_session() -> Session:
    if not _ACTIVE:
        raise NetworkBlockedError("no harness session is collecting violations")
    return _ACTIVE[-1]


def _is_local_address(address: object) -> bool:
    """Whether ``address`` names the local machine and needs no network.

    Args:
        address: Whatever ``socket.connect`` was handed: a host/port tuple for
            an IP socket, or a bare path for ``AF_UNIX``.

    Returns:
        ``True`` only when locality is positively established. An address the
        block cannot classify is treated as remote, so the default is the
        refusal rather than a hole.
    """
    if isinstance(address, (bytes, str)):
        return True  # AF_UNIX / AF_VSOCK: a local path, never the network
    if not isinstance(address, tuple) or not address:
        return False
    host = address[0]
    if isinstance(host, bytes):
        return host == b""
    if not isinstance(host, str):
        return False
    if host in {"localhost", "localhost.localdomain", ""}:
        return True
    try:
        return ipaddress.ip_address(host.split("%", 1)[0]).is_loopback
    except ValueError:
        # A name: name resolution is already blocked, so nothing can dial it.
        return False


class _LogCapture(logging.Handler):
    """Collect WARNING-and-above records instead of printing them."""

    def __init__(self) -> None:
        super().__init__(level=logging.WARNING)
        self.records: list[logging.LogRecord] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.records.append(record)

    def take(self) -> list[logging.LogRecord]:
        out = self.records
        self.records = []
        return out


class _BlockedSocket(socket.socket):
    """A socket that refuses to connect anywhere but the local machine.

    Loopback is allowed because the interpreter's own machinery needs it: the
    asyncio event loop builds a self-pipe out of a ``socketpair()`` at
    construction time, and a block that broke that would fail every proof for a
    reason that has nothing to do with the proof. Local IPC addresses (a bare
    path, i.e. ``AF_UNIX``) are local by definition. Every other host is
    refused, and the refusal is recorded as a violation.
    """

    def _check(self, name: str, address: object) -> None:
        if _is_local_address(address):
            return
        message = f"{name}({address!r})"
        _active_session()._violations.append(message)
        raise NetworkBlockedError(f"network blocked (--offline): {message}")

    def connect(self, address: object) -> None:  # type: ignore[override]
        self._check("socket.connect", address)
        super().connect(address)

    def connect_ex(self, address: object) -> int:  # type: ignore[override]
        self._check("socket.connect_ex", address)
        return super().connect_ex(address)


class Session:
    """Per-run harness state for one functional proof.

    Args:
        tool: Script name, used in the summary line.
        offline: Install the network block and the log capture.
        keep_fixtures: Keep the scratch directory for inspection. Ignored when
            the run failed — a failed proof must not leave state behind.
    """

    def __init__(self, *, tool: str, offline: bool, keep_fixtures: bool) -> None:
        self.tool = tool
        self.offline = offline
        self.keep_fixtures = keep_fixtures
        self._expected: list[str] = []
        self._seen: list[str] = []
        self._unexpected: list[logging.LogRecord] = []
        self._violations: list[str] = []
        self._scratch: list[Path] = []
        self._capture: _LogCapture | None = None
        # Saved state is namespaced PER MODULE it was taken from, and taken out
        # of the dict before it is written back. One flat mapping was the bug
        # this replaced: ``finish`` restored the whole mapping onto ``socket``,
        # so the two logging keys were set as attributes named
        # "root.handlers"/"root.level" on the socket module, the root logger's
        # own handlers were then read back out of an already-cleared dict (so
        # the console handler was dropped and never returned), and a second
        # ``finish`` cleared them again.
        self._saved_socket: dict[str, object] = {}
        self._saved_root: tuple[list[logging.Handler], int] | None = None

    # -- network block ----------------------------------------------------

    def block_network(self) -> None:
        """Refuse every name resolution and every non-local connect."""
        if not self.offline:
            return
        if self._saved_socket:
            raise RuntimeError("the network block is already installed")

        def refuse(name: str):
            def _blocked(*args: object, **kwargs: object):
                detail = args[0] if args else kwargs.get("host", "")
                message = f"{name}({detail!r})"
                self._violations.append(message)
                raise NetworkBlockedError(f"network blocked (--offline): {message}")

            return _blocked

        for name in (
            "getaddrinfo",
            "gethostbyname",
            "gethostbyname_ex",
            "create_connection",
        ):
            self._saved_socket[name] = getattr(socket, name)
            setattr(socket, name, refuse(name))
        self._saved_socket["socket"] = socket.socket
        socket.socket = _BlockedSocket  # type: ignore[misc, assignment]
        _ACTIVE.append(self)

    def unblock_network(self) -> None:
        # Emptied first: a second call (a run that finishes twice, or an
        # unblock before the block was ever installed) must restore nothing
        # rather than re-apply whatever is left in the mapping.
        saved, self._saved_socket = self._saved_socket, {}
        for name, value in saved.items():
            setattr(socket, name, value)
        if self in _ACTIVE:
            _ACTIVE.remove(self)

    # -- log capture ------------------------------------------------------

    def capture_logs(self) -> None:
        """Route ``WARNING``+ to the capture instead of the console."""
        if not self.offline or self._capture is not None:
            return
        root = logging.getLogger()
        self._capture = _LogCapture()
        self._saved_root = (list(root.handlers), root.level)
        root.handlers = [self._capture]
        root.setLevel(logging.WARNING)

    def _restore_logs(self) -> None:
        """Hand the root logger its own handlers and level back, once."""
        if self._saved_root is None:
            return
        saved, self._saved_root = self._saved_root, None
        root = logging.getLogger()
        root.handlers = list(saved[0])
        root.setLevel(saved[1])

    def expect_warning(self, fragment: str) -> None:
        """Register a warning this proof provokes on purpose.

        The run fails if it is never logged, so the registration cannot be used
        to silence the gate permanently.
        """
        self._expected.append(fragment)

    def _drain_logs(self) -> None:
        if self._capture is None:
            return
        for record in self._capture.take():
            message = record.getMessage()
            matched = next(
                (f for f in self._expected if f in message),
                None,
            )
            if matched is None:
                self._unexpected.append(record)
                continue
            # A registered warning may repeat (the SSRF guard refusing several
            # probes); only the FIRST occurrence marks the registration as
            # satisfied. Matching is per record, so a repeat of a registered
            # warning is not an unexpected one.
            if matched not in self._seen:
                self._seen.append(matched)

    # -- scratch directory ------------------------------------------------

    def scratch_dir(self, prefix: str, *, root: Path | None = None) -> Path:
        """Create a scratch directory that the run is guaranteed to clean up.

        The directory is created inside the project on purpose: strict settings
        validation resolves every configured output path against the project
        root and refuses one that escapes it, so a scratch dir in the system
        temp made these proofs abort at ``load_settings_strict`` before any
        stage ran.
        """
        base = root if root is not None else REPO_ROOT
        path = Path(tempfile.mkdtemp(prefix=prefix, dir=str(base)))
        self._scratch.append(path)
        return path

    def _discard_scratch(self) -> None:
        for path in self._scratch:
            shutil.rmtree(path, ignore_errors=True)
        self._scratch = []

    # -- verdict ----------------------------------------------------------

    def finish(self, ok: bool) -> int:
        """Clean up, report, and return the process exit code.

        Idempotent: every captured record is drained, every saved state is
        handed back and every violation is reported from state that the
        restoration above has already cleared, so a second call reports the
        same verdict and changes nothing.
        """
        self._drain_logs()
        self.unblock_network()
        self._restore_logs()

        problems: list[str] = []
        if not ok:
            problems.append("the tool reported a failed check")
        for fragment in self._expected:
            if fragment not in self._seen:
                problems.append(f"an expected warning was never logged: {fragment!r}")
        problems.extend(
            f"unexpected {record.levelname}: {record.name}: {record.getMessage()}"
            for record in self._unexpected
        )
        problems.extend(f"network call: {call}" for call in self._violations)

        if self.keep_fixtures and ok:
            kept = ", ".join(str(path) for path in self._scratch)
            if kept:
                print(f"== fixtures kept for inspection: {kept}")
        else:
            self._discard_scratch()

        if self.offline:
            print(
                f"== offline: network=blocked warnings={len(self._unexpected)} "
                f"expected={len(self._seen)}/{len(self._expected)}"
            )
        for problem in problems:
            print(f"== FAIL: {problem}")
        return 1 if problems else 0


def build_parser(description: str) -> argparse.ArgumentParser:
    """Return the argument parser every tool under ``tools/`` shares."""
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument(
        "--offline",
        action="store_true",
        help=(
            "block the network, require a warning-free run and fail on any "
            "network call (what CI runs)"
        ),
    )
    parser.add_argument(
        "--keep-fixtures",
        action="store_true",
        help=(
            "keep the scratch directory for inspection; ignored when the run "
            "failed, so a broken proof never leaves state behind"
        ),
    )
    return parser


def start_session(args: argparse.Namespace, tool: str) -> Session:
    session = Session(
        tool=tool,
        offline=bool(args.offline),
        keep_fixtures=bool(args.keep_fixtures),
    )
    session.block_network()
    session.capture_logs()
    return session


if __name__ == "__main__":  # pragma: no cover - not an entry point
    raise SystemExit(
        "tools/_harness.py is a shared harness, not a proof: run "
        "python tools/chk_agg.py (see tools/README.md)"
    )
