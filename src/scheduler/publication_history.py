"""Bounded read-only history of subscription files at the checked-out commit."""

from __future__ import annotations

import base64
import json
import logging
import os
import re
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from src.aggregator.output import is_watermark_vmess

logger = logging.getLogger(__name__)
_MAX_BYTES = 2 * 1024 * 1024
_MAX_LINKS = 200
_MAX_SNAPSHOTS = 8
_WINDOW = 5
_SPLITS = ("blacklist", "whitelist")
_READ_ERRORS = (OSError, ValueError, subprocess.SubprocessError, RecursionError)


def _git(root: Path, *args: str) -> bytes:
    # Never fetch missing blobs or forward workflow credentials to a child.
    env = {
        k: os.environ[k]
        for k in ("PATH", "SYSTEMROOT", "PATHEXT", "TEMP", "TMP")
        if k in os.environ
    }
    env.update(GIT_TERMINAL_PROMPT="0", GIT_NO_LAZY_FETCH="1")
    return subprocess.run(
        ["git", "--literal-pathspecs", *args],
        cwd=root,
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        stdin=subprocess.DEVNULL,
        timeout=5,
        env=env,
    ).stdout


def _blob(root: Path, rev: str, path: str) -> bytes:
    name = f"{rev}:{path}"
    if int(_git(root, "cat-file", "-s", name)) > _MAX_BYTES:
        msg = "oversized history blob"
        raise ValueError(msg)
    return _git(root, "cat-file", "blob", name)


def _links(data: bytes) -> list[str]:
    text = base64.b64decode(data.strip(), validate=True).decode("utf-8")
    return [
        s
        for line in text.splitlines()
        if (s := line.strip())
        and "://" in s
        and len(s) <= 16384
        and not is_watermark_vmess(s)
    ]


def _allowed(path: str) -> bool:
    return bool(
        re.fullmatch(r"output/[A-Za-z0-9_./-]+", path)
    ) and ".." not in path.split("/")


def _conclusive(lists: dict[str, Any], key: str) -> bool:
    checked_any = False
    for name in (key,) if key in _SPLITS else _SPLITS:
        stats = lists.get(name, {})
        unknown = stats.get("xray_no_verdict", 0) + stats.get("singbox_no_verdict", 0)
        checked = stats.get("xray_checked", 0) + stats.get("singbox_checked", 0)
        if (
            (unknown and unknown >= checked)
            or stats.get("fail_open")
            or stats.get("reason") == "no_proxies"
        ):
            return False
        checked_any |= checked > 0
    return checked_any


@dataclass
class PublicationHistory:
    """Links go only into the normal parse pipeline, never into the report."""

    files: dict[str, dict[str, Any]] = field(default_factory=dict)
    sources: list[SimpleNamespace] = field(default_factory=list, repr=False)
    _previous: dict[str, Any] = field(default_factory=dict, repr=False)

    @classmethod
    def load(
        cls,
        root: Path,
        paths: dict[str, str],
        summary_path: str,
        *,
        reserve_hours: int,
        stale_hours: int,
    ) -> PublicationHistory:
        result = cls()
        if not (root / ".git").exists():
            return result
        now = int(time.time())
        try:
            rev = _git(root, "rev-parse", "HEAD").decode("ascii").strip()
            shallow = (
                _git(root, "rev-parse", "--is-shallow-repository").strip() == b"true"
            )
        except _READ_ERRORS:
            logger.warning("Cannot read local publication history.")
            return result
        if _allowed(summary_path):
            try:
                old = json.loads(_blob(root, rev, summary_path))
                if isinstance(old, dict) and isinstance(old.get("continuity"), dict):
                    result._previous = old["continuity"]
            except _READ_ERRORS:
                logger.info("No readable prior continuity summary.")
        for key, path in paths.items():
            if not _allowed(path):
                continue
            try:
                # The previous run may have withheld its output. Read the actual
                # committed count even when the local file has been overwritten.
                current = _links(_blob(root, rev, path))
                info: dict[str, Any] = {
                    "file": path,
                    "previous_count": len(current),
                    "stale_hours": stale_hours,
                }
                result.files[key] = info
                history = _git(
                    root,
                    "log",
                    "--first-parent",
                    "--no-renames",
                    f"-n{_MAX_SNAPSHOTS}",
                    "--format=%H %ct %P",
                    rev,
                    "--",
                    path,
                )
                candidates: dict[str, None] = {}
                for index, row in enumerate(history.decode("ascii").splitlines()):
                    commit, stamp, *parents = row.split()
                    # A shallow boundary looks like a creation commit. Its date
                    # cannot establish the age of a file inherited from its parent.
                    if shallow and not parents:
                        break
                    age = now - int(stamp)
                    if age < 0:
                        break
                    if index == 0:
                        info.update(
                            previous_at=int(stamp),
                            age_minutes=age // 60,
                            stale=age >= stale_hours * 3600,
                        )
                    if (
                        key not in _SPLITS
                        or not reserve_hours
                        or age > reserve_hours * 3600
                    ):
                        break
                    batch = current if index == 0 else _links(_blob(root, commit, path))
                    if not batch:
                        break
                    for line in batch:
                        candidates[line] = None
                        if len(candidates) >= _MAX_LINKS:
                            break
                    if len(candidates) >= _MAX_LINKS:
                        break
                if candidates:
                    info["reserve_candidates"] = len(candidates)
                    result.sources.append(
                        SimpleNamespace(
                            name=f"published-history-{key}",
                            list_type=key,
                            files=[(path, "\n".join(candidates))],
                            default_country=None,
                        )
                    )
            except _READ_ERRORS:
                logger.warning("Incomplete publication history for %s.", key)
        return result

    def finalize(self, outcome: Any, *, now: int | None = None) -> None:
        """Refresh file ages after publish: committed files are fresh again."""
        timestamp = int(time.time()) if now is None else now
        changed = getattr(outcome, "changed", ())
        changed_paths = (
            {str(path).replace("\\", "/") for path in changed}
            if isinstance(changed, (list, tuple, set, frozenset))
            else set()
        )
        for info in self.files.values():
            updated = info.get("file") in changed_paths
            info["updated_this_run"] = updated
            stamp = info.get("previous_at")
            if updated:
                info["published_at"] = timestamp
                info["age_minutes"] = 0
                info["stale"] = False
                info["age_known"] = True
                continue
            info.pop("published_at", None)
            if type(stamp) is int and 0 < stamp <= timestamp:
                age = timestamp - stamp
                info["age_minutes"] = age // 60
                info["stale"] = age >= info.get("stale_hours", 6) * 3600
                info["age_known"] = True
            else:
                info["age_minutes"] = None
                info["stale"] = False
                info["age_known"] = False

    def evaluate(
        self, outputs: dict[str, Any], validation: dict[str, Any], floor: int
    ) -> set[str]:
        """Hold a >50% drop until two comparable, conclusive runs agree."""
        held: set[str] = set()
        lists = validation.get("lists") or {}
        for key, info in self.files.items():
            count = outputs.get(key, {}).get("count", 0)
            old = self._previous.get(key)
            if not isinstance(old, dict) or old.get("file") != info["file"]:
                old = {}
            past = old.get("recent_counts")
            recent = (
                [n for n in past if type(n) is int and 0 <= n <= 100000]
                if isinstance(past, list)
                else []
            )
            info["recent_counts"] = [*recent[-(_WINDOW - 1) :], count]
            previous = info["previous_count"]
            if count < max(1, floor) or count * 2 >= previous:
                continue
            reliable = _conclusive(lists, key)
            if (
                reliable
                and old.get("confirmable") is True
                and old.get("previous_count") == previous
                and old.get("previous_at") == info.get("previous_at")
                and recent
                and count * 2 >= recent[-1]
            ):
                info["drop_confirmed"] = True
                continue
            info.update(drop_held=True, confirmable=reliable)
            held.add(info["file"])
            logger.warning(
                "Holding %s: %d -> %d; awaiting a conclusive repeat.",
                key,
                previous,
                count,
            )
        return held
