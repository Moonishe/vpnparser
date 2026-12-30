"""Tests for src.sources.manager — 100% coverage target."""

from __future__ import annotations

import asyncio
import base64
import json
import math
import time
from concurrent.futures import Future
from email.utils import formatdate
from unittest import mock

import httpx
import pytest

import src.sources.manager as manager_module
import src.utils.net as net_module
from src.scheduler.settings import SettingsParseError
from src.sources.github import (
    GitHubRateLimitError,
    SourceBudget,
    charge_source_content,
)
from src.sources.list_types import DEFAULT_LIST_TYPE
from src.sources.manager import (
    SourceConfigError,
    SourceManager,
    SourceResult,
    validate_source_definition,
    validate_sources_document,
)


def _empty_sources_file(tmp_path):
    path = tmp_path / "empty-sources.json"
    path.write_text('{"sources": []}', encoding="utf-8")
    return str(path)


def _empty_settings_file(tmp_path):
    path = tmp_path / "empty-settings.yaml"
    path.write_text("sources:\n  max_concurrent_fetches: 10\n", encoding="utf-8")
    return str(path)


def _budget_settings_file(tmp_path, **values):
    path = tmp_path / "budget-settings.yaml"
    lines = ["sources:", "  max_concurrent_fetches: 10"]
    lines.extend(f"  {key}: {value}" for key, value in values.items())
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return str(path)


# ===================================================================
# _redact_url / _safe_error_message
# ===================================================================


def test_redact_url_masks_query_token() -> None:
    """``?token=`` query values are masked, not only userinfo credentials."""
    assert (
        manager_module._redact_url("https://raw.example.com/f?token=SECRET123")
        == "https://raw.example.com/f?token=***"
    )
    assert (
        manager_module._redact_url("https://u:p@host.example/f")
        == "https://***@host.example/f"
    )


def test_safe_error_message_masks_query_token() -> None:
    """Error strings land in run-summary.json; tokens must not survive."""
    exc = ValueError("fetch of https://raw.example.com/f?token=SECRET123 failed")
    message = manager_module._safe_error_message(exc)
    assert "SECRET123" not in message
    assert "token=***" in message


# ===================================================================
# _FakeResponse helper
# ===================================================================


class _FakeResponse:
    """Simulates an httpx.Response, including the streaming interface."""

    def __init__(
        self,
        status_code: int = 200,
        *,
        text: str = "",
        headers: dict[str, str] | None = None,
        chunks: list[bytes] | None = None,
    ):
        self.status_code = status_code
        self.text = text
        self.headers = headers or {}
        self.encoding = "utf-8"
        self._chunks = chunks

    async def aiter_bytes(self):
        for chunk in (
            self._chunks if self._chunks is not None else [self.text.encode("utf-8")]
        ):
            yield chunk

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise httpx.HTTPStatusError(
                f"{self.status_code} error",
                request=mock.MagicMock(),
                response=self,
            )

    def json(self):
        return {}


class _NeverEndingResponse(_FakeResponse):
    """A 200 whose body never completes — the slow-drip / slowloris source.

    Every individual read succeeds, so a per-operation timeout never fires;
    only a wall-clock budget around the whole transfer can stop it.
    """

    def __init__(self) -> None:
        super().__init__(200, text="")

    async def aiter_bytes(self):
        yield b"x"
        await asyncio.Event().wait()  # never set: the drip never ends


class _FakeStream:
    """Async context manager returned by a fake ``client.stream(...)``."""

    def __init__(self, handler, url: str):
        self._handler = handler
        self._url = url

    async def __aenter__(self) -> _FakeResponse:
        # The handler may raise to simulate a transport error, exactly like
        # httpx does when the request is sent inside the context manager.
        return self._handler(self._url)

    async def __aexit__(self, *args) -> None:
        return None


def _streaming_client(
    handler,
    requested: list[str] | None = None,
    calls: list[dict] | None = None,
):
    """Build an httpx.AsyncClient stand-in whose stream() calls *handler*.

    Args:
        handler: Called with the requested URL; returns a fake response.
        requested: Collects every requested URL, in order.
        calls: Collects ``{"url": ..., **stream kwargs}`` for assertions on the
            headers and extensions the manager attaches.
    """

    class _Client:
        def __init__(self, *args, **kwargs):
            self.kwargs = kwargs

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return None

        def stream(self, method, url, **kwargs):
            if requested is not None:
                requested.append(url)
            if calls is not None:
                calls.append({"url": url, **kwargs})
            return _FakeStream(handler, url)

    return _Client


#: Address the fake resolver hands back for every host it approves. The manager
#: connects to the address it validated, so requests carry this literal.
PUBLIC_IP = "93.184.216.34"


def _patch_url_guard(
    monkeypatch,
    blocked: set[str] | None = None,
    addresses: list[str] | None = None,
) -> None:
    """Replace the SSRF resolver with a host blocklist so no DNS is needed.

    Blocked hosts resolve to nothing, which is how ``resolve_global_ips``
    reports both "does not resolve" and "resolves into private space".
    """
    blocked_hosts = blocked or set()
    answers = addresses if addresses is not None else [PUBLIC_IP]

    async def fake_resolve_global_ips(host: str, **kwargs) -> list[str]:
        return [] if host in blocked_hosts else list(answers)

    monkeypatch.setattr(
        "src.sources.manager.resolve_global_ips",
        fake_resolve_global_ips,
    )


# ===================================================================
# Config loading tests
# ===================================================================


def test_source_bool_normalizes_true_and_false_strings() -> None:
    for value in ("true", "yes", "on", "1"):
        assert manager_module._source_bool(value, "source.enabled") is True
    for value in ("false", "no", "off", "0", " FALSE "):
        assert manager_module._source_bool(value, "source.enabled") is False


class TestConfigLoading:
    def test_init_with_missing_files(self, tmp_path) -> None:
        with pytest.raises(FileNotFoundError, match="Sources file not found"):
            SourceManager(
                sources_file=str(tmp_path / "missing.json"),
                settings_file=_empty_settings_file(tmp_path),
            )
        with pytest.raises(FileNotFoundError, match="Settings file not found"):
            SourceManager(
                sources_file=_empty_sources_file(tmp_path),
                settings_file=str(tmp_path / "missing.yaml"),
            )

    def test_sources_file_with_utf8_bom_is_loaded(self, tmp_path) -> None:
        """A Windows PowerShell BOM must not abort startup.

        ``> config/sources.json`` from PowerShell 5.1 writes a UTF-8 BOM, and
        ``json.load`` rejects a leading U+FEFF with "Expecting value" — the
        whole pipeline died at construction time over a byte-order mark.
        """
        sources_file = tmp_path / "sources.json"
        payload = json.dumps(
            {
                "sources": [
                    {
                        "name": "src1",
                        "type": "raw",
                        "owner": "o",
                        "repo": "r",
                        "path": "",
                        "enabled": True,
                    },
                ],
            },
        )
        sources_file.write_text(payload, encoding="utf-8-sig")
        assert sources_file.read_bytes().startswith(b"\xef\xbb\xbf")

        sm = SourceManager(
            sources_file=str(sources_file),
            settings_file=_empty_settings_file(tmp_path),
        )
        assert [source["name"] for source in sm.sources] == ["src1"]

    def test_init_with_valid_files(self, tmp_path) -> None:
        sources_file = tmp_path / "sources.json"
        sources_file.write_text(
            json.dumps(
                {
                    "sources": [
                        {
                            "name": "src1",
                            "type": "raw",
                            "owner": "o",
                            "repo": "r",
                            "path": "",
                            "enabled": True,
                        },
                    ]
                }
            ),
            encoding="utf-8",
        )
        settings_file = tmp_path / "settings.yaml"
        settings_file.write_text(
            "sources:\n  max_concurrent_fetches: 5\n", encoding="utf-8"
        )

        sm = SourceManager(
            sources_file=str(sources_file),
            settings_file=str(settings_file),
        )
        assert len(sm.sources) == 1
        assert sm.sources[0]["name"] == "src1"
        assert sm.settings["sources"]["max_concurrent_fetches"] == 5
        assert sm._semaphore._value == 5

    def test_init_bad_max_concurrent_fails_fast(self, tmp_path) -> None:
        settings_file = tmp_path / "settings.yaml"
        settings_file.write_text(
            "sources:\n  max_concurrent_fetches: invalid\n", encoding="utf-8"
        )

        with pytest.raises(SettingsParseError, match="expected number"):
            SourceManager(
                sources_file=_empty_sources_file(tmp_path),
                settings_file=str(settings_file),
            )

    def test_load_settings_yaml_error(self, tmp_path) -> None:
        settings_file = tmp_path / "settings.yaml"
        settings_file.write_text("{invalid: yaml: [\n", encoding="utf-8")

        with pytest.raises(SettingsParseError, match="failed to parse"):
            SourceManager(
                sources_file=_empty_sources_file(tmp_path),
                settings_file=str(settings_file),
            )

    def test_load_settings_os_error(self, tmp_path, monkeypatch) -> None:
        settings_file = tmp_path / "settings.yaml"
        settings_file.write_text("key: val\n", encoding="utf-8")

        import yaml as yaml_mod

        def broken_yaml_load(stream):
            raise OSError("disk read error")

        monkeypatch.setattr(yaml_mod, "safe_load", broken_yaml_load)

        with pytest.raises(SettingsParseError, match="could not be read"):
            SourceManager(
                sources_file=_empty_sources_file(tmp_path),
                settings_file=str(settings_file),
            )

    def test_load_sources_json_decode_error(self, tmp_path) -> None:
        sources_file = tmp_path / "sources.json"
        sources_file.write_text("not json\n", encoding="utf-8")

        with pytest.raises(SourceConfigError, match="Failed to load sources file"):
            SourceManager(
                sources_file=str(sources_file),
                settings_file=_empty_settings_file(tmp_path),
            )

    def test_load_sources_rejects_duplicate_json_keys(self, tmp_path) -> None:
        sources_file = tmp_path / "sources.json"
        sources_file.write_text(
            '{"sources": [], "sources": []}',
            encoding="utf-8",
        )

        with pytest.raises(SourceConfigError, match="duplicate JSON key"):
            SourceManager(
                sources_file=str(sources_file),
                settings_file=_empty_settings_file(tmp_path),
            )

    def test_load_sources_os_error(self, tmp_path, monkeypatch) -> None:
        sources_file = tmp_path / "sources.json"
        sources_file.write_text("[]\n", encoding="utf-8")

        import json as json_mod

        def broken_json_load(fh, **_kwargs):
            raise OSError("disk read error")

        monkeypatch.setattr(json_mod, "load", broken_json_load)

        with pytest.raises(SourceConfigError, match="Failed to load sources file"):
            SourceManager(
                sources_file=str(sources_file),
                settings_file=_empty_settings_file(tmp_path),
            )

    def test_sources_reject_non_object_entries(self, tmp_path) -> None:
        sources_file = tmp_path / "sources.json"
        sources_file.write_text(
            json.dumps(
                {
                    "sources": [
                        {
                            "name": "valid",
                            "type": "url",
                            "url": "https://example.com/a.txt",
                            "enabled": True,
                        },
                        "not a dict",
                    ]
                }
            ),
            encoding="utf-8",
        )

        with pytest.raises(SourceConfigError, match=r"sources\[1\].*mapping"):
            SourceManager(
                sources_file=str(sources_file),
                settings_file=_empty_settings_file(tmp_path),
            )

    def test_sources_rejects_non_object_root(self, tmp_path) -> None:
        sources_file = tmp_path / "sources.json"
        sources_file.write_text('"just a string"', encoding="utf-8")

        with pytest.raises(SourceConfigError, match="root must be an object"):
            SourceManager(
                sources_file=str(sources_file),
                settings_file=_empty_settings_file(tmp_path),
            )

    def test_settings_not_a_dict(self, tmp_path) -> None:
        settings_file = tmp_path / "settings.yaml"
        settings_file.write_text("just a string\n", encoding="utf-8")

        with pytest.raises(SettingsParseError, match="non-empty mapping"):
            SourceManager(
                sources_file=_empty_sources_file(tmp_path),
                settings_file=str(settings_file),
            )

    def test_enabled_sources_filters(self, tmp_path) -> None:
        sources_file = tmp_path / "sources.json"
        sources_file.write_text(
            json.dumps(
                {
                    "sources": [
                        {
                            "name": "enabled1",
                            "type": "url",
                            "url": "https://example.com/1.txt",
                            "enabled": True,
                        },
                        {
                            "name": "disabled",
                            "type": "url",
                            "url": "https://example.com/2.txt",
                            "enabled": False,
                        },
                        {
                            "name": "enabled2",
                            "type": "url",
                            "url": "https://example.com/3.txt",
                            "enabled": "true",
                        },
                        {
                            "name": "no_enabled_field",
                            "type": "url",
                            "url": "https://example.com/4.txt",
                        },
                    ]
                }
            ),
            encoding="utf-8",
        )

        sm = SourceManager(
            sources_file=str(sources_file),
            settings_file=_empty_settings_file(tmp_path),
        )
        enabled = sm.enabled_sources()
        assert len(enabled) == 2
        assert enabled[0]["name"] == "enabled1"
        assert enabled[1]["name"] == "enabled2"

    def test_enabled_sources_parses_negative_strings(self, tmp_path) -> None:
        """Hand-written "false"/"no"/"0"/"off" disable a source.

        Plain bool() would enable all of them — every non-empty string is
        truthy.
        """
        sources_file = tmp_path / "sources.json"
        sources_file.write_text(
            json.dumps(
                {
                    "sources": [
                        {
                            "name": "off_false",
                            "type": "url",
                            "url": "https://example.com/1.txt",
                            "enabled": "false",
                        },
                        {
                            "name": "off_no",
                            "type": "url",
                            "url": "https://example.com/2.txt",
                            "enabled": "No",
                        },
                        {
                            "name": "off_zero",
                            "type": "url",
                            "url": "https://example.com/3.txt",
                            "enabled": "0",
                        },
                        {
                            "name": "off_off",
                            "type": "url",
                            "url": "https://example.com/4.txt",
                            "enabled": "off",
                        },
                        {
                            "name": "on_yes",
                            "type": "url",
                            "url": "https://example.com/5.txt",
                            "enabled": "yes",
                        },
                        {
                            "name": "on_one",
                            "type": "url",
                            "url": "https://example.com/6.txt",
                            "enabled": 1,
                        },
                    ]
                }
            ),
            encoding="utf-8",
        )

        sm = SourceManager(
            sources_file=str(sources_file),
            settings_file=_empty_settings_file(tmp_path),
        )
        assert [s["name"] for s in sm.enabled_sources()] == ["on_yes", "on_one"]

    def test_unknown_source_field_fails_fast(self, tmp_path) -> None:
        sources_file = tmp_path / "sources.json"
        sources_file.write_text(
            json.dumps(
                {
                    "sources": [
                        {
                            "name": "bad",
                            "type": "url",
                            "url": "https://example.com/a.txt",
                            "mystery": True,
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )

        with pytest.raises(SourceConfigError, match="unknown field"):
            SourceManager(
                sources_file=str(sources_file),
                settings_file=_empty_settings_file(tmp_path),
            )

    def test_unknown_list_type_fails_fast(self, tmp_path) -> None:
        sources_file = tmp_path / "sources.json"
        sources_file.write_text(
            json.dumps(
                {
                    "sources": [
                        {
                            "name": "bad",
                            "type": "url",
                            "url": "https://example.com/a.txt",
                            "list_type": "surprise",
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )

        with pytest.raises(SourceConfigError, match="unknown list_type"):
            SourceManager(
                sources_file=str(sources_file),
                settings_file=_empty_settings_file(tmp_path),
            )

    def test_invalid_source_path_fails_fast(self, tmp_path) -> None:
        sources_file = tmp_path / "sources.json"
        sources_file.write_text(
            json.dumps(
                {
                    "sources": [
                        {
                            "name": "bad",
                            "type": "subscription",
                            "owner": "o",
                            "repo": "r",
                            "path": "../secret.txt",
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )

        with pytest.raises(SourceConfigError, match="repository-relative"):
            SourceManager(
                sources_file=str(sources_file),
                settings_file=_empty_settings_file(tmp_path),
            )

    def test_relative_config_paths_use_project_root(
        self, tmp_path, monkeypatch
    ) -> None:
        root = tmp_path / "root"
        (root / "config").mkdir(parents=True)
        (root / "config" / "sources.json").write_text(
            '{"sources": []}', encoding="utf-8"
        )
        (root / "config" / "settings.yaml").write_text(
            "sources:\n  max_concurrent_fetches: 2\n", encoding="utf-8"
        )
        monkeypatch.setenv("VPNPARSER_PROJECT_ROOT", str(root))

        sm = SourceManager("config/sources.json", "config/settings.yaml")

        assert sm.sources_file == (root / "config" / "sources.json").resolve()
        assert sm.settings_file == (root / "config" / "settings.yaml").resolve()
        assert sm._semaphore._value == 2

    def test_empty_github_api_base_falls_back(self, tmp_path) -> None:
        """A present-but-null github_api_base must not reach GitHubClient.

        YAML parses a bare ``github_api_base:`` as None, and
        ``None.rstrip("/")`` inside GitHubClient would kill the pipeline at
        startup.
        """
        settings_file = tmp_path / "settings.yaml"
        settings_file.write_text("sources:\n  github_api_base:\n", encoding="utf-8")

        sm = SourceManager(
            sources_file=_empty_sources_file(tmp_path),
            settings_file=str(settings_file),
        )
        assert sm._github.api_base == "https://api.github.com"


# ===================================================================
# fetch_all
# ===================================================================


class TestFetchAll:
    def test_fetch_all_empty_enabled_returns_empty(self, tmp_path, monkeypatch) -> None:
        sm = SourceManager(
            sources_file=_empty_sources_file(tmp_path),
            settings_file=_empty_settings_file(tmp_path),
        )
        # No sources configured at all
        monkeypatch.setattr(sm, "sources", [])
        result = asyncio.run(sm.fetch_all())
        assert result == []

    def test_fetch_all_all_succeed(self, tmp_path, monkeypatch) -> None:
        sources_file = tmp_path / "sources.json"
        sources_file.write_text(
            json.dumps(
                {
                    "sources": [
                        {
                            "name": "a",
                            "type": "raw",
                            "enabled": True,
                            "owner": "o",
                            "repo": "r",
                            "path": "dir",
                        },
                        {
                            "name": "b",
                            "type": "raw",
                            "enabled": True,
                            "owner": "o",
                            "repo": "r",
                            "path": "dir2",
                        },
                    ]
                }
            ),
            encoding="utf-8",
        )

        sm = SourceManager(
            sources_file=str(sources_file),
            settings_file=_empty_settings_file(tmp_path),
        )

        async def fake_fetch_source(src):
            return SourceResult(
                source_name=src.get("name", "?"),
                files=[("f.txt", "content")],
            )

        monkeypatch.setattr(sm, "fetch_source", fake_fetch_source)

        results = asyncio.run(sm.fetch_all())
        assert len(results) == 2
        assert results[0].source_name == "a"
        assert results[0].ok is True
        assert results[1].source_name == "b"

    def test_fetch_all_partial_failures(self, tmp_path, monkeypatch) -> None:
        sources_file = tmp_path / "sources.json"
        sources_file.write_text(
            json.dumps(
                {
                    "sources": [
                        {
                            "name": "good",
                            "type": "raw",
                            "enabled": True,
                            "owner": "o",
                            "repo": "r",
                            "path": "",
                        },
                        {
                            "name": "bad",
                            "type": "raw",
                            "enabled": True,
                            "owner": "o",
                            "repo": "r",
                            "path": "",
                        },
                    ]
                }
            ),
            encoding="utf-8",
        )

        sm = SourceManager(
            sources_file=str(sources_file),
            settings_file=_empty_settings_file(tmp_path),
        )

        async def fake_fetch_source(src):
            name = src.get("name", "?")
            if name == "bad":
                return SourceResult(source_name=name, error="something failed")
            return SourceResult(source_name=name, files=[("f.txt", "c")])

        monkeypatch.setattr(sm, "fetch_source", fake_fetch_source)

        results = asyncio.run(sm.fetch_all())
        assert len(results) == 2
        assert results[0].source_name == "good"
        assert results[0].ok is True
        assert results[1].source_name == "bad"
        assert results[1].ok is False
        assert results[1].error == "something failed"

    def test_fetch_all_task_exception(self, tmp_path, monkeypatch) -> None:
        """A task that raises a raw Exception is captured as error."""
        sources_file = tmp_path / "sources.json"
        sources_file.write_text(
            json.dumps(
                {
                    "sources": [
                        {
                            "name": "raising",
                            "type": "raw",
                            "enabled": True,
                            "owner": "o",
                            "repo": "r",
                            "path": "",
                        },
                    ]
                }
            ),
            encoding="utf-8",
        )

        sm = SourceManager(
            sources_file=str(sources_file),
            settings_file=_empty_settings_file(tmp_path),
        )

        async def fake_fetch_source(src):
            raise ValueError("unexpected crash")

        monkeypatch.setattr(sm, "fetch_source", fake_fetch_source)

        results = asyncio.run(sm.fetch_all())
        assert len(results) == 1
        assert results[0].ok is False
        assert "unexpected crash" in results[0].error

    def test_fetch_all_task_exception_keeps_the_declared_hints(
        self, tmp_path, monkeypatch
    ) -> None:
        """A crashed source still reports the metadata its definition declared.

        ``fetch_all`` builds the error result itself instead of delegating to
        ``fetch_source``, so the exception branch is a second implementation of
        the success path's contract. It used to stop at ``SourceResult``'s
        dataclass defaults, which is the one place where a source's own
        ``list_type``/``default_country`` silently vanished: the parse stage
        reads both off the result even for a failed fetch, and an operator
        debugging the crash could not even tell WHICH list or country the
        source belonged to.
        """
        sources_file = tmp_path / "sources.json"
        sources_file.write_text(
            json.dumps(
                {
                    "sources": [
                        {
                            "name": "raising",
                            "type": "raw",
                            "enabled": True,
                            "owner": "o",
                            "repo": "r",
                            "path": "",
                            "list_type": "whitelist",
                            "default_country": "de",
                        },
                    ]
                }
            ),
            encoding="utf-8",
        )
        sm = SourceManager(
            sources_file=str(sources_file),
            settings_file=_empty_settings_file(tmp_path),
        )

        async def fake_fetch_source(_src):
            raise ValueError("unexpected crash")

        monkeypatch.setattr(sm, "fetch_source", fake_fetch_source)

        results = asyncio.run(sm.fetch_all())
        assert len(results) == 1
        assert results[0].ok is False
        assert results[0].list_type == "whitelist"
        assert results[0].default_country == "DE"

    def test_fetch_all_task_exception_degrades_unreadable_hints(
        self, tmp_path, monkeypatch
    ) -> None:
        """An unreadable hint must not replace the error being reported.

        The crash path runs when a task raised anything at all, and the
        definition itself may be what is broken — so a hint that cannot be
        resolved falls back to the dataclass defaults instead of raising a
        second time on top of         the original failure.
        """
        sources_file = tmp_path / "sources.json"
        sources_file.write_text(
            json.dumps(
                {
                    "sources": [
                        {
                            "name": "raising",
                            "type": "raw",
                            "enabled": True,
                            "owner": "o",
                            "repo": "r",
                            "path": "",
                        },
                    ]
                }
            ),
            encoding="utf-8",
        )
        sm = SourceManager(
            sources_file=str(sources_file),
            settings_file=_empty_settings_file(tmp_path),
        )

        def _boom(*_args: object, **_kwargs: object) -> object:
            raise RuntimeError("the hint itself is broken")

        async def fake_fetch_source(_src):
            raise ValueError("unexpected crash")

        monkeypatch.setattr(sm, "fetch_source", fake_fetch_source)
        monkeypatch.setattr(manager_module, "infer_source_list_type", _boom)
        monkeypatch.setattr(sm, "_source_default_country", staticmethod(_boom))

        results = asyncio.run(sm.fetch_all())
        assert len(results) == 1
        assert results[0].ok is False
        assert results[0].error is not None
        assert "unexpected crash" in results[0].error
        assert results[0].list_type == DEFAULT_LIST_TYPE
        assert results[0].default_country is None

    def test_declared_hints_tolerates_a_non_dict_source(self, tmp_path) -> None:
        """The crash path must not need a usable definition to report a crash.

        ``fetch_all`` pairs each result with the source it came from; a
        definition that is not a mapping cannot yield either hint, so both
        degrade to the dataclass defaults instead of raising here.
        """
        sm = SourceManager(
            sources_file=_empty_sources_file(tmp_path),
            settings_file=_empty_settings_file(tmp_path),
        )
        assert sm._declared_hints("not-a-source") == (DEFAULT_LIST_TYPE, None)
        assert sm._declared_hints(None) == (DEFAULT_LIST_TYPE, None)
        # A usable definition still reports both hints.
        assert sm._declared_hints(
            {"name": "declared", "list_type": "whitelist", "default_country": "de"},
        ) == ("whitelist", "DE")

    def test_fetch_all_base_exception_propagates(self, tmp_path, monkeypatch) -> None:
        """Cancellation / SystemExit must propagate, not be swallowed."""
        sources_file = tmp_path / "sources.json"
        sources_file.write_text(
            json.dumps(
                {
                    "sources": [
                        {
                            "name": "cancel",
                            "type": "raw",
                            "enabled": True,
                            "owner": "o",
                            "repo": "r",
                            "path": "",
                        },
                    ]
                }
            ),
            encoding="utf-8",
        )

        sm = SourceManager(
            sources_file=str(sources_file),
            settings_file=_empty_settings_file(tmp_path),
        )

        async def fake_fetch_source(src):
            raise asyncio.CancelledError()

        monkeypatch.setattr(sm, "fetch_source", fake_fetch_source)

        with pytest.raises(asyncio.CancelledError):
            asyncio.run(sm.fetch_all())


class TestSourceBudgets:
    def test_global_budget_is_shared_across_sequential_sources(
        self, tmp_path, monkeypatch
    ) -> None:
        sm = SourceManager(
            sources_file=_empty_sources_file(tmp_path),
            settings_file=_budget_settings_file(
                tmp_path,
                max_bytes_per_source=8,
                max_bytes_per_run=10,
            ),
        )

        async def fake_direct(url, **_kwargs):
            return "123456"

        monkeypatch.setattr(sm, "_fetch_direct_url", fake_direct)
        source = {
            "name": "direct",
            "type": "url",
            "url": "https://example.com/list.txt",
        }

        first = asyncio.run(sm.fetch_source(source))
        second = asyncio.run(sm.fetch_source(source))

        assert first.ok is True
        assert second.ok is False
        assert "fetch budget" in second.error
        assert sm._run_budget.bytes_used == 6

    def test_fetch_all_shares_link_and_file_budgets(
        self, tmp_path, monkeypatch
    ) -> None:
        sources_file = tmp_path / "sources.json"
        sources_file.write_text(
            json.dumps(
                {
                    "sources": [
                        {
                            "name": "one",
                            "type": "url",
                            "url": "https://example.com/one.txt",
                            "enabled": True,
                        },
                        {
                            "name": "two",
                            "type": "url",
                            "url": "https://example.com/two.txt",
                            "enabled": True,
                        },
                    ]
                }
            ),
            encoding="utf-8",
        )
        sm = SourceManager(
            sources_file=str(sources_file),
            settings_file=_budget_settings_file(
                tmp_path,
                max_links_per_run=1,
                max_files_per_run=2,
            ),
        )

        async def fake_direct(url, **_kwargs):
            return "vless://one"

        monkeypatch.setattr(sm, "_fetch_direct_url", fake_direct)
        results = asyncio.run(sm.fetch_all())

        assert [result.ok for result in results].count(True) == 1
        assert sm._run_budget.links_used == 1
        assert sm._run_budget.files_used == 1

    def test_url_list_drops_files_over_source_budget(
        self, tmp_path, monkeypatch
    ) -> None:
        """The index costs a file slot, so it is part of ``max_files_per_source``.

        Charged with ``file_count=0`` the index was free, and the whole
        ``max_files_per_source`` ceiling was then available to listed URLs that
        the byte budget rejected one by one — up to 200 further 12 MiB
        downloads for a source that could retain none of them.
        """
        sm = SourceManager(
            sources_file=_empty_sources_file(tmp_path),
            settings_file=_budget_settings_file(
                tmp_path,
                max_files_per_source=2,
                max_files_per_run=10,
            ),
        )

        async def fake_direct(url, **_kwargs):
            if url.endswith("index.txt"):
                return "\n".join(
                    [
                        "https://example.com/a.txt",
                        "https://example.com/b.txt",
                        "https://example.com/c.txt",
                    ]
                )
            return "x"

        monkeypatch.setattr(sm, "_fetch_direct_url", fake_direct)
        result = asyncio.run(
            sm.fetch_source(
                {
                    "name": "listed",
                    "type": "url-list",
                    "url": "https://example.com/index.txt",
                }
            )
        )

        assert result.ok is True
        # One slot went to the index, one to the first listed URL.
        assert result.files == [("a.txt", "x")]
        assert sm._run_budget.files_used == 2

    def test_direct_subscription_drops_excess_decoded_links(
        self, tmp_path, monkeypatch
    ) -> None:
        sm = SourceManager(
            sources_file=_empty_sources_file(tmp_path),
            settings_file=_budget_settings_file(
                tmp_path,
                max_links_per_source=1,
                max_links_per_run=1,
            ),
        )
        payload = base64.b64encode(
            b"vless://one@example.com:443\ntrojan://two@example.com:443"
        ).decode("ascii")

        async def fake_direct(url, **_kwargs):
            return payload

        monkeypatch.setattr(sm, "_fetch_direct_url", fake_direct)
        result = asyncio.run(
            sm.fetch_source(
                {
                    "name": "subscription",
                    "type": "subscription",
                    "url": "https://example.com/subscription",
                }
            )
        )

        assert result.ok is False
        assert "fetch budget" in result.error
        assert sm._run_budget.links_used == 0

    def test_url_source_charges_decoded_subscription_links(
        self, tmp_path, monkeypatch
    ) -> None:
        """A base64 blob from a plain ``url`` source is tariffed, not free.

        ``count_subscription_links`` used to be enabled for ``type:
        subscription`` only, so the very same payload served from a ``url``
        source decoded to 500 configs and was charged ZERO links — walking
        straight through max_links_per_source and max_links_per_run.
        """
        sm = SourceManager(
            sources_file=_empty_sources_file(tmp_path),
            settings_file=_budget_settings_file(
                tmp_path,
                max_links_per_source=10,
                max_links_per_run=100,
            ),
        )
        payload = base64.b64encode(
            "\n".join(f"vless://n{i}@example.com:443" for i in range(50)).encode(),
        ).decode("ascii")

        async def fake_direct(url, **_kwargs):
            return payload

        monkeypatch.setattr(sm, "_fetch_direct_url", fake_direct)
        result = asyncio.run(
            sm.fetch_source(
                {
                    "name": "injected",
                    "type": "url",
                    "url": "https://example.com/list.txt",
                }
            )
        )

        assert result.ok is False
        assert "fetch budget" in (result.error or "")
        assert sm._run_budget.links_used == 0

    def test_url_source_charges_decoded_links_that_fit(
        self, tmp_path, monkeypatch
    ) -> None:
        """The decoded count is what gets charged, not a flat 0."""
        sm = SourceManager(
            sources_file=_empty_sources_file(tmp_path),
            settings_file=_budget_settings_file(
                tmp_path,
                max_links_per_source=10,
                max_links_per_run=100,
            ),
        )
        payload = base64.b64encode(
            b"vless://one@example.com:443\ntrojan://two@example.com:443",
        ).decode("ascii")

        async def fake_direct(url, **_kwargs):
            return payload

        monkeypatch.setattr(sm, "_fetch_direct_url", fake_direct)
        result = asyncio.run(
            sm.fetch_source(
                {
                    "name": "decoded",
                    "type": "url",
                    "url": "https://example.com/list.txt",
                }
            )
        )

        assert result.ok is True
        assert sm._run_budget.links_used == 2

    def test_url_list_charges_decoded_links_of_listed_files(
        self, tmp_path, monkeypatch
    ) -> None:
        """The same tariffing applies inside a url-list: index and files."""
        sm = SourceManager(
            sources_file=_empty_sources_file(tmp_path),
            settings_file=_budget_settings_file(
                tmp_path,
                max_links_per_source=3,
                max_links_per_run=100,
            ),
        )
        index = "\n".join(f"https://example.com/{name}.txt" for name in ("a", "b", "c"))
        blob = base64.b64encode(
            "\n".join(f"vless://n{i}@example.com:443" for i in range(20)).encode(),
        ).decode("ascii")

        async def fake_direct(url, **_kwargs):
            if str(url).endswith("index.txt"):
                return index
            return blob

        monkeypatch.setattr(sm, "_fetch_direct_url", fake_direct)
        result = asyncio.run(
            sm.fetch_source(
                {
                    "name": "listed",
                    "type": "url-list",
                    "url": "https://example.com/index.txt",
                }
            )
        )

        # The first listed blob is over the 3-link ceiling on its own.
        assert result.ok is False
        assert sm._run_budget.links_used == 0

    def test_url_list_index_is_charged_its_decoded_links(
        self, tmp_path, monkeypatch
    ) -> None:
        """A base64 *index* cannot smuggle configs past the link ceiling."""
        sm = SourceManager(
            sources_file=_empty_sources_file(tmp_path),
            settings_file=_budget_settings_file(
                tmp_path,
                max_links_per_source=5,
                max_links_per_run=100,
            ),
        )
        blob = base64.b64encode(
            "\n".join(f"vless://n{i}@example.com:443" for i in range(30)).encode(),
        ).decode("ascii")

        async def fake_direct(url, **_kwargs):
            return blob

        monkeypatch.setattr(sm, "_fetch_direct_url", fake_direct)
        result = asyncio.run(
            sm._fetch_url_list(
                {"name": "index", "url": "https://example.com/index.txt"},
                "index",
                DEFAULT_LIST_TYPE,
                None,
            )
        )

        assert result.ok is False
        assert "fetch budget" in (result.error or "")
        assert sm._run_budget.links_used == 0

    def test_raw_and_subscription_pass_the_source_budget(
        self, tmp_path, monkeypatch
    ) -> None:
        sm = SourceManager(
            sources_file=_empty_sources_file(tmp_path),
            settings_file=_budget_settings_file(
                tmp_path,
                max_files_per_source=1,
                max_files_per_run=2,
            ),
        )
        seen = []

        async def fake_directory(*_args, budget=None, **_kwargs):
            seen.append(budget)
            return [("kept.txt", "vless://one")]

        async def fake_file(*_args, budget=None, **_kwargs):
            seen.append(budget)
            assert charge_source_content(budget, "vless://one")
            return "vless://one"

        monkeypatch.setattr(sm._github, "fetch_directory", fake_directory)
        monkeypatch.setattr(sm._github, "fetch_file", fake_file)

        raw = asyncio.run(
            sm.fetch_source(
                {
                    "name": "raw",
                    "type": "raw",
                    "owner": "o",
                    "repo": "r",
                    "path": "dir",
                }
            )
        )
        subscription = asyncio.run(
            sm.fetch_source(
                {
                    "name": "subscription",
                    "type": "subscription",
                    "owner": "o",
                    "repo": "r",
                    "path": "sub.txt",
                }
            )
        )

        assert raw.ok is True
        assert subscription.ok is True
        assert len(seen) == 2
        assert all(
            item is not sm._run_budget and item.global_budget is sm._run_budget
            for item in seen
        )


# ===================================================================
# _fetch_with_semaphore
# ===================================================================


class TestFetchWithSemaphore:
    def test_semaphore_bounds_concurrency(self, tmp_path, monkeypatch) -> None:
        sm = SourceManager(
            sources_file=_empty_sources_file(tmp_path),
            settings_file=_empty_settings_file(tmp_path),
        )
        call_order = []

        async def slow_fetch(src):
            call_order.append(src.get("name"))
            await asyncio.sleep(0.01)
            return SourceResult(source_name=src.get("name", "?"))

        monkeypatch.setattr(sm, "fetch_source", slow_fetch)

        sources = [
            {"name": "a", "type": "raw", "enabled": True},
            {"name": "b", "type": "raw", "enabled": True},
        ]
        monkeypatch.setattr(sm, "sources", sources)

        results = asyncio.run(sm.fetch_all())
        assert len(results) == 2


# ===================================================================
# fetch_source — routing
# ===================================================================


class TestFetchSourceRouting:
    def test_unknown_source_type(self, tmp_path) -> None:
        sm = SourceManager(
            sources_file=_empty_sources_file(tmp_path),
            settings_file=_empty_settings_file(tmp_path),
        )
        result = asyncio.run(
            sm.fetch_source(
                {
                    "name": "weird",
                    "type": "unknown-type",
                    "owner": "o",
                    "repo": "r",
                }
            )
        )
        assert result.ok is False
        assert "unknown source type" in result.error

    def test_source_exception_caught(self, tmp_path) -> None:
        sm = SourceManager(
            sources_file=_empty_sources_file(tmp_path),
            settings_file=_empty_settings_file(tmp_path),
        )

        class ExplodingSource(dict):
            pass

        src = ExplodingSource({"name": "boom", "type": "raw"})
        # Monkeypatch get to raise
        monkeypatch = pytest.MonkeyPatch()
        monkeypatch.setitem(src, "type", "raw")

        # Force an exception in the try block by making owner access fail
        async def fail_fetch():
            # This won't be reached; the exception should happen during source.get
            pass

        # The simplest way: pass a source that raises on .get
        class BadDict(dict):
            def get(self, key, default=None):
                if key == "owner":
                    raise RuntimeError("oops")
                return super().get(key, default)

        result = asyncio.run(sm.fetch_source(BadDict({"name": "bad", "type": "raw"})))
        assert result.ok is False
        assert result.error is not None

    def test_exception_in_fetch_source_caught(self, tmp_path, monkeypatch) -> None:
        """Any exception in fetch_source is caught and returned as error."""
        sm = SourceManager(
            sources_file=_empty_sources_file(tmp_path),
            settings_file=_empty_settings_file(tmp_path),
        )

        async def failing_fetch(*args, **kwargs):
            raise httpx.ConnectError("network error")

        monkeypatch.setattr(sm._github, "fetch_file", failing_fetch)

        result = asyncio.run(
            sm.fetch_source(
                {
                    "name": "net fail",
                    "type": "subscription",
                    "owner": "o",
                    "repo": "r",
                    "path": "f.txt",
                }
            )
        )
        assert result.ok is False
        assert "network error" in result.error


# ===================================================================
# fetch_source — URL / subscription type
# ===================================================================


class TestFetchSourceUrl:
    def test_url_type_fetches(self, tmp_path) -> None:
        sm = SourceManager(
            sources_file=_empty_sources_file(tmp_path),
            settings_file=_empty_settings_file(tmp_path),
        )

        async def fake_direct(url, **kw):
            return "content-from-url"

        monkeypatch = pytest.MonkeyPatch()
        monkeypatch.setattr(sm, "_fetch_direct_url", fake_direct)

        result = asyncio.run(
            sm.fetch_source(
                {
                    "name": "direct",
                    "type": "url",
                    "url": "https://example.com/sub.txt",
                    "list_type": "blacklist",
                }
            )
        )
        assert result.ok is True
        assert result.files == [("sub.txt", "content-from-url")]
        assert result.list_type == "blacklist"

    def test_url_type_empty_content(self, tmp_path) -> None:
        sm = SourceManager(
            sources_file=_empty_sources_file(tmp_path),
            settings_file=_empty_settings_file(tmp_path),
        )

        async def fake_direct(url, **kw):
            return ""

        monkeypatch = pytest.MonkeyPatch()
        monkeypatch.setattr(sm, "_fetch_direct_url", fake_direct)

        result = asyncio.run(
            sm.fetch_source(
                {
                    "name": "empty-url",
                    "type": "url",
                    "url": "https://example.com/empty.txt",
                }
            )
        )
        assert result.ok is False
        assert "empty or not found" in result.error

    def test_subscription_with_url_type(self, tmp_path) -> None:
        sm = SourceManager(
            sources_file=_empty_sources_file(tmp_path),
            settings_file=_empty_settings_file(tmp_path),
        )

        async def fake_direct(url, **kw):
            return "subscription-data"

        monkeypatch = pytest.MonkeyPatch()
        monkeypatch.setattr(sm, "_fetch_direct_url", fake_direct)

        result = asyncio.run(
            sm.fetch_source(
                {
                    "name": "sub-url",
                    "type": "subscription",
                    "url": "https://example.com/sub",
                }
            )
        )
        assert result.ok is True
        assert result.files == [("sub", "subscription-data")]

    def test_subscription_with_url_but_empty(self, tmp_path) -> None:
        sm = SourceManager(
            sources_file=_empty_sources_file(tmp_path),
            settings_file=_empty_settings_file(tmp_path),
        )

        async def fake_direct(url, **kw):
            return ""

        monkeypatch = pytest.MonkeyPatch()
        monkeypatch.setattr(sm, "_fetch_direct_url", fake_direct)

        result = asyncio.run(
            sm.fetch_source(
                {
                    "name": "sub-empty",
                    "type": "subscription",
                    "url": "https://example.com/sub",
                }
            )
        )
        assert result.ok is False

    def test_url_type_with_filename(self, tmp_path) -> None:
        sm = SourceManager(
            sources_file=_empty_sources_file(tmp_path),
            settings_file=_empty_settings_file(tmp_path),
        )

        async def fake_direct(url, **kw):
            return "data"

        monkeypatch = pytest.MonkeyPatch()
        monkeypatch.setattr(sm, "_fetch_direct_url", fake_direct)

        result = asyncio.run(
            sm.fetch_source(
                {
                    "name": "custom-name",
                    "type": "url",
                    "url": "https://example.com/data.txt",
                    "filename": "myfile.txt",
                }
            )
        )
        assert result.ok is True
        assert result.files == [("myfile.txt", "data")]

    def test_url_type_custom_list_type_and_country(self, tmp_path) -> None:
        sm = SourceManager(
            sources_file=_empty_sources_file(tmp_path),
            settings_file=_empty_settings_file(tmp_path),
        )

        async def fake_direct(url, **kw):
            return "data"

        monkeypatch = pytest.MonkeyPatch()
        monkeypatch.setattr(sm, "_fetch_direct_url", fake_direct)

        result = asyncio.run(
            sm.fetch_source(
                {
                    "name": "custom",
                    "type": "url",
                    "url": "https://example.com/d.txt",
                    "list_type": "whitelist",
                    "default_country": "DE",
                }
            )
        )
        assert result.ok is True
        assert result.list_type == "whitelist"
        assert result.default_country == "DE"


# ===================================================================
# fetch_source — GitHub subscription type
# ===================================================================


class TestFetchSourceSubscription:
    def test_missing_owner_repo(self, tmp_path) -> None:
        sm = SourceManager(
            sources_file=_empty_sources_file(tmp_path),
            settings_file=_empty_settings_file(tmp_path),
        )
        result = asyncio.run(
            sm.fetch_source(
                {
                    "name": "no-owner",
                    "type": "subscription",
                }
            )
        )
        assert result.ok is False
        assert "missing owner/repo" in result.error

    def test_missing_path(self, tmp_path) -> None:
        sm = SourceManager(
            sources_file=_empty_sources_file(tmp_path),
            settings_file=_empty_settings_file(tmp_path),
        )
        result = asyncio.run(
            sm.fetch_source(
                {
                    "name": "no-path",
                    "type": "subscription",
                    "owner": "o",
                    "repo": "r",
                }
            )
        )
        assert result.ok is False
        assert "requires a file path" in result.error

    def test_successful_fetch(self, tmp_path, monkeypatch) -> None:
        sm = SourceManager(
            sources_file=_empty_sources_file(tmp_path),
            settings_file=_empty_settings_file(tmp_path),
        )

        async def fake_fetch_file(
            owner, repo, path, branch="main", *, budget=None, **_kwargs
        ):
            return "file-content"

        monkeypatch.setattr(sm._github, "fetch_file", fake_fetch_file)

        result = asyncio.run(
            sm.fetch_source(
                {
                    "name": "sub1",
                    "type": "subscription",
                    "owner": "o",
                    "repo": "r",
                    "path": "dir/sub.txt",
                    "list_type": "mixed",
                }
            )
        )
        assert result.ok is True
        assert result.files == [("sub.txt", "file-content")]

    def test_empty_file(self, tmp_path, monkeypatch) -> None:
        sm = SourceManager(
            sources_file=_empty_sources_file(tmp_path),
            settings_file=_empty_settings_file(tmp_path),
        )

        async def fake_fetch_file(
            owner, repo, path, branch="main", *, budget=None, **_kwargs
        ):
            return ""

        monkeypatch.setattr(sm._github, "fetch_file", fake_fetch_file)

        result = asyncio.run(
            sm.fetch_source(
                {
                    "name": "empty-sub",
                    "type": "subscription",
                    "owner": "o",
                    "repo": "r",
                    "path": "empty.txt",
                }
            )
        )
        assert result.ok is False
        assert "empty or not found" in result.error

    def test_subscription_with_country_info(self, tmp_path, monkeypatch) -> None:
        sm = SourceManager(
            sources_file=_empty_sources_file(tmp_path),
            settings_file=_empty_settings_file(tmp_path),
        )

        async def fake_fetch_file(
            owner, repo, path, branch="main", *, budget=None, **_kwargs
        ):
            return "data"

        monkeypatch.setattr(sm._github, "fetch_file", fake_fetch_file)

        result = asyncio.run(
            sm.fetch_source(
                {
                    "name": "sub-country",
                    "type": "subscription",
                    "owner": "o",
                    "repo": "r",
                    "path": "f.txt",
                    "default_country": "RU",
                    "list_type": "blacklist",
                }
            )
        )
        assert result.ok is True
        assert result.default_country == "RU"
        assert result.list_type == "blacklist"


# ===================================================================
# fetch_source — raw type with filters
# ===================================================================


class TestFetchSourceRaw:
    def test_empty_directory(self, tmp_path, monkeypatch) -> None:
        sm = SourceManager(
            sources_file=_empty_sources_file(tmp_path),
            settings_file=_empty_settings_file(tmp_path),
        )

        async def fake_fetch_directory(*args, **kwargs):
            return []

        monkeypatch.setattr(sm._github, "fetch_directory", fake_fetch_directory)

        result = asyncio.run(
            sm.fetch_source(
                {
                    "name": "raw-empty",
                    "type": "raw",
                    "owner": "o",
                    "repo": "r",
                    "path": "empty_dir",
                }
            )
        )
        assert result.ok is False
        assert "empty or not found" in result.error

    def test_successful_raw_with_filters(self, tmp_path, monkeypatch) -> None:
        sm = SourceManager(
            sources_file=_empty_sources_file(tmp_path),
            settings_file=_empty_settings_file(tmp_path),
        )

        async def fake_fetch_directory(*args, **kwargs):
            return [
                ("keep.txt", "content1"),
                ("skip.txt", "content2"),
            ]

        monkeypatch.setattr(sm._github, "fetch_directory", fake_fetch_directory)

        result = asyncio.run(
            sm.fetch_source(
                {
                    "name": "raw-filtered",
                    "type": "raw",
                    "owner": "o",
                    "repo": "r",
                    "path": "dir",
                    "include_files": ["keep.txt"],
                    "list_type": "whitelist",
                }
            )
        )
        assert result.ok is True
        assert result.files == [("keep.txt", "content1")]
        assert result.list_type == "whitelist"

    def test_raw_with_custom_depth_and_max_files(self, tmp_path, monkeypatch) -> None:
        sm = SourceManager(
            sources_file=_empty_sources_file(tmp_path),
            settings_file=_empty_settings_file(tmp_path),
        )

        captured = {}

        async def fake_fetch_directory(*args, **kwargs):
            captured["args"] = (args, kwargs)
            return [("f.txt", "c")]

        monkeypatch.setattr(sm._github, "fetch_directory", fake_fetch_directory)

        result = asyncio.run(
            sm.fetch_source(
                {
                    "name": "custom-params",
                    "type": "raw",
                    "owner": "o",
                    "repo": "r",
                    "path": "dir",
                    "max_depth": 5,
                    "max_files": 100,
                }
            )
        )
        assert result.ok is True
        # Verify parameters passed through
        kws = captured["args"][1]
        assert kws.get("max_depth") == 5
        assert kws.get("max_files") == 100


# ===================================================================
# _fetch_direct_url
# ===================================================================


class TestFetchDirectUrl:
    def test_fetch_direct_url_success(self, tmp_path, monkeypatch) -> None:
        sm = SourceManager(
            sources_file=_empty_sources_file(tmp_path),
            settings_file=_empty_settings_file(tmp_path),
        )
        _patch_url_guard(monkeypatch)
        monkeypatch.setattr(
            "src.sources.manager.httpx.AsyncClient",
            _streaming_client(lambda url: _FakeResponse(text="hello world")),
        )

        result = asyncio.run(sm._fetch_direct_url("https://example.com/f.txt"))
        assert result == "hello world"

    def test_fetch_direct_url_404(self, tmp_path, monkeypatch) -> None:
        sm = SourceManager(
            sources_file=_empty_sources_file(tmp_path),
            settings_file=_empty_settings_file(tmp_path),
        )
        _patch_url_guard(monkeypatch)
        monkeypatch.setattr(
            "src.sources.manager.httpx.AsyncClient",
            _streaming_client(lambda url: _FakeResponse(status_code=404)),
        )

        result = asyncio.run(sm._fetch_direct_url("https://example.com/missing.txt"))
        assert result == ""

    def test_fetch_direct_url_raises_on_invalid_scheme(self) -> None:
        sm = SourceManager(
            sources_file="config/sources.json",
            settings_file="config/settings.yaml",
        )
        with pytest.raises(ValueError, match="absolute HTTP/HTTPS"):
            asyncio.run(sm._fetch_direct_url("ftp://example.com/f.txt"))

    def test_fetch_direct_url_gate_time_excluded_from_budget(
        self, tmp_path, monkeypatch
    ) -> None:
        """Gate wait must not be charged against the fetch budget.

        A slow gate that alone exceeds ``timeout * DOWNLOAD_TIMEOUT_FACTOR``
        must not time out the validated fetch itself — the gate is acquired
        outside the wall-clock budget so queue time is not the host's fault.
        """
        sm = SourceManager(
            sources_file=_empty_sources_file(tmp_path),
            settings_file=_empty_settings_file(tmp_path),
        )
        monkeypatch.setattr(
            "src.sources.manager.httpx.AsyncClient",
            _streaming_client(lambda url: _FakeResponse(text="hello world")),
        )
        monkeypatch.setattr(
            SourceManager,
            "_get_validated",
            mock.AsyncMock(return_value="ok"),
        )

        class _SlowGate:
            async def __aenter__(self) -> None:
                await asyncio.sleep(1.0)

            async def __aexit__(self, *exc) -> bool:
                return False

        monkeypatch.setattr("src.sources.manager._download_gate", lambda: _SlowGate())

        # budget = 0.1 * 4.0 = 0.4s, far below the 1.0s gate wait.
        result = asyncio.run(
            sm._fetch_direct_url("https://example.com/f.txt", timeout=0.1)
        )
        assert result == "ok"

    def test_fetch_direct_url_retry_then_success(self, tmp_path, monkeypatch) -> None:
        sm = SourceManager(
            sources_file=_empty_sources_file(tmp_path),
            settings_file=_empty_settings_file(tmp_path),
        )
        attempt = {"count": 0}

        def flaky(url):
            attempt["count"] += 1
            if attempt["count"] == 1:
                raise httpx.ConnectError("transient")
            return _FakeResponse(text="final")

        _patch_url_guard(monkeypatch)
        monkeypatch.setattr(
            "src.sources.manager.httpx.AsyncClient",
            _streaming_client(flaky),
        )

        async def fake_sleep(_secs):
            pass

        monkeypatch.setattr("src.sources.manager.asyncio.sleep", fake_sleep)

        result = asyncio.run(sm._fetch_direct_url("https://example.com/f.txt"))
        assert result == "final"
        assert attempt["count"] == 2

    def test_fetch_direct_url_all_attempts_fail(self, tmp_path, monkeypatch) -> None:
        sm = SourceManager(
            sources_file=_empty_sources_file(tmp_path),
            settings_file=_empty_settings_file(tmp_path),
        )

        def always_fail(url):
            raise httpx.ConnectError("always fails")

        _patch_url_guard(monkeypatch)
        monkeypatch.setattr(
            "src.sources.manager.httpx.AsyncClient",
            _streaming_client(always_fail),
        )

        async def fake_sleep(_secs):
            pass

        monkeypatch.setattr("src.sources.manager.asyncio.sleep", fake_sleep)

        with pytest.raises(httpx.ConnectError):
            asyncio.run(sm._fetch_direct_url("https://example.com/f.txt"))

    def test_fetch_direct_url_http_error_retries(self, tmp_path, monkeypatch) -> None:
        sm = SourceManager(
            sources_file=_empty_sources_file(tmp_path),
            settings_file=_empty_settings_file(tmp_path),
        )
        attempt = {"count": 0}

        def flaky(url):
            attempt["count"] += 1
            if attempt["count"] < 3:
                return _FakeResponse(status_code=500)
            return _FakeResponse(text="ok")

        _patch_url_guard(monkeypatch)
        monkeypatch.setattr(
            "src.sources.manager.httpx.AsyncClient",
            _streaming_client(flaky),
        )

        async def fake_sleep(_secs):
            pass

        monkeypatch.setattr("src.sources.manager.asyncio.sleep", fake_sleep)

        result = asyncio.run(sm._fetch_direct_url("https://example.com/f.txt"))
        assert result == "ok"
        assert attempt["count"] == 3

    # --- SSRF guard (regression) ----------------------------------------

    def test_fetch_direct_url_rejects_private_host(
        self, tmp_path, monkeypatch, caplog
    ) -> None:
        """A URL resolving to a private address is never requested."""
        caplog.set_level("WARNING")
        sm = SourceManager(
            sources_file=_empty_sources_file(tmp_path),
            settings_file=_empty_settings_file(tmp_path),
        )
        requested: list[str] = []
        _patch_url_guard(monkeypatch, blocked={"127.0.0.1"})
        monkeypatch.setattr(
            "src.sources.manager.httpx.AsyncClient",
            _streaming_client(lambda url: _FakeResponse(text="secret"), requested),
        )

        with pytest.raises(ValueError, match="non-public url"):
            asyncio.run(sm._fetch_direct_url("http://127.0.0.1:9200/_cat/indices"))
        assert requested == []
        assert "Dropped non-public source url" in caplog.text

    def test_fetch_direct_url_redirect_to_loopback_not_followed(
        self, tmp_path, monkeypatch
    ) -> None:
        """A public URL redirecting to 127.0.0.1 must not reach the loopback."""
        sm = SourceManager(
            sources_file=_empty_sources_file(tmp_path),
            settings_file=_empty_settings_file(tmp_path),
        )
        requested: list[str] = []

        def redirector(url):
            if "127.0.0.1" in url:  # pragma: no cover - must never happen
                return _FakeResponse(text="internal data")
            return _FakeResponse(
                status_code=302,
                headers={"location": "http://127.0.0.1:9200/_cat/indices"},
            )

        _patch_url_guard(monkeypatch, blocked={"127.0.0.1"})
        monkeypatch.setattr(
            "src.sources.manager.httpx.AsyncClient",
            _streaming_client(redirector, requested),
        )

        # The redirect is both a https->http downgrade and non-public; the
        # downgrade guard fires first and must refuse it either way.
        with pytest.raises(ValueError, match="https->http redirect refused"):
            asyncio.run(sm._fetch_direct_url("https://example.com/redirect"))
        # Only the first hop is requested, and it goes to the validated address.
        assert requested == [f"https://{PUBLIC_IP}/redirect"]

    def test_fetch_direct_url_https_to_http_downgrade_refused(
        self, tmp_path, monkeypatch
    ) -> None:
        """An https source redirecting to a *public* http URL is still refused."""
        sm = SourceManager(
            sources_file=_empty_sources_file(tmp_path),
            settings_file=_empty_settings_file(tmp_path),
        )
        requested: list[str] = []

        def redirector(url):
            if "example.org" in url:  # pragma: no cover - must never happen
                return _FakeResponse(text="plaintext payload")
            return _FakeResponse(
                status_code=302,
                headers={"location": "http://example.org/payload"},
            )

        _patch_url_guard(monkeypatch)
        monkeypatch.setattr(
            "src.sources.manager.httpx.AsyncClient",
            _streaming_client(redirector, requested),
        )

        with pytest.raises(ValueError, match="https->http redirect refused"):
            asyncio.run(sm._fetch_direct_url("https://example.com/start"))
        assert requested == [f"https://{PUBLIC_IP}/start"]

    def test_fetch_direct_url_follows_public_redirect(
        self, tmp_path, monkeypatch
    ) -> None:
        """A redirect to another public host is followed and validated."""
        sm = SourceManager(
            sources_file=_empty_sources_file(tmp_path),
            settings_file=_empty_settings_file(tmp_path),
        )
        requested: list[str] = []

        def redirector(url):
            if url.endswith("/final.txt"):
                return _FakeResponse(text="payload")
            return _FakeResponse(status_code=301, headers={"location": "/final.txt"})

        _patch_url_guard(monkeypatch)
        monkeypatch.setattr(
            "src.sources.manager.httpx.AsyncClient",
            _streaming_client(redirector, requested),
        )

        result = asyncio.run(sm._fetch_direct_url("https://example.com/start"))
        assert result == "payload"
        # The relative Location is resolved against the logical URL, and each
        # hop is then requested on the address that hop was validated on.
        assert requested == [
            f"https://{PUBLIC_IP}/start",
            f"https://{PUBLIC_IP}/final.txt",
        ]

    def test_fetch_direct_url_redirect_loop_is_bounded(
        self, tmp_path, monkeypatch
    ) -> None:
        """An endless redirect chain raises instead of looping forever."""
        sm = SourceManager(
            sources_file=_empty_sources_file(tmp_path),
            settings_file=_empty_settings_file(tmp_path),
        )
        requested: list[str] = []
        counter = {"n": 0}

        def redirector(url):
            counter["n"] += 1
            return _FakeResponse(
                status_code=302,
                headers={"location": f"/hop{counter['n']}"},
            )

        _patch_url_guard(monkeypatch)
        monkeypatch.setattr(
            "src.sources.manager.httpx.AsyncClient",
            _streaming_client(redirector, requested),
        )

        with pytest.raises(ValueError, match="too many redirects"):
            asyncio.run(sm._fetch_direct_url("https://example.com/start"))
        assert len(requested) == 6

    # --- response size cap (regression) ---------------------------------

    def test_fetch_direct_url_oversized_body_discarded(
        self, tmp_path, monkeypatch, caplog
    ) -> None:
        """A body past MAX_DOWNLOAD_BYTES is dropped instead of buffered."""
        caplog.set_level("WARNING")
        sm = SourceManager(
            sources_file=_empty_sources_file(tmp_path),
            settings_file=_empty_settings_file(tmp_path),
        )
        monkeypatch.setattr("src.sources.manager.MAX_DOWNLOAD_BYTES", 8)
        _patch_url_guard(monkeypatch)
        monkeypatch.setattr(
            "src.sources.manager.httpx.AsyncClient",
            _streaming_client(
                lambda url: _FakeResponse(chunks=[b"12345", b"67890", b"more"]),
            ),
        )

        result = asyncio.run(sm._fetch_direct_url("https://example.com/huge.txt"))
        assert result == ""
        assert "oversized response" in caplog.text

    # --- total download time cap (regression) ---------------------------

    def test_fetch_direct_url_bounds_total_transfer_time(
        self, tmp_path, monkeypatch
    ) -> None:
        """A slow-drip source cannot hold the fetch open indefinitely.

        ``timeout`` is a *per-operation* limit — httpx restarts the read timer
        on every chunk — so a host trickling bytes stayed under both the
        timeout and MAX_DOWNLOAD_BYTES while parking the fetch stage forever.
        """
        sm = SourceManager(
            sources_file=_empty_sources_file(tmp_path),
            settings_file=_empty_settings_file(tmp_path),
        )
        _patch_url_guard(monkeypatch)
        monkeypatch.setattr(
            "src.sources.manager.httpx.AsyncClient",
            _streaming_client(lambda url: _NeverEndingResponse()),
        )

        async def scenario() -> str:
            # The outer bound only keeps a regression from hanging the suite;
            # it is 25x the inner budget (0.05s * DOWNLOAD_TIMEOUT_FACTOR).
            return await asyncio.wait_for(
                sm._fetch_direct_url(
                    "https://example.com/drip.txt",
                    timeout=0.05,
                    attempts=1,
                ),
                timeout=5.0,
            )

        with pytest.raises(TimeoutError, match="exceeded its 0.2s budget"):
            asyncio.run(scenario())

    def test_fetch_direct_url_retries_after_wall_clock_timeout(
        self, tmp_path, monkeypatch
    ) -> None:
        """A timed-out attempt is retried like any other transport failure."""
        sm = SourceManager(
            sources_file=_empty_sources_file(tmp_path),
            settings_file=_empty_settings_file(tmp_path),
        )
        attempt = {"count": 0}

        def flaky(url):
            attempt["count"] += 1
            if attempt["count"] == 1:
                return _NeverEndingResponse()
            return _FakeResponse(text="final")

        _patch_url_guard(monkeypatch)
        monkeypatch.setattr(
            "src.sources.manager.httpx.AsyncClient",
            _streaming_client(flaky),
        )

        async def fake_sleep(_secs):
            pass

        monkeypatch.setattr("src.sources.manager.asyncio.sleep", fake_sleep)

        result = asyncio.run(
            sm._fetch_direct_url(
                "https://example.com/drip.txt",
                timeout=0.05,
                attempts=2,
            ),
        )
        assert result == "final"
        assert attempt["count"] == 2

    def test_filename_from_url(self) -> None:
        sm = SourceManager(
            sources_file="config/sources.json",
            settings_file="config/settings.yaml",
        )
        assert sm._filename_from_url("https://example.com/dir/file.txt") == "file.txt"
        assert sm._filename_from_url("https://example.com/") == ""
        assert sm._filename_from_url("") == ""
        # For a string without path separators, PurePosixPath.name returns the whole string
        assert sm._filename_from_url("not-a-url") == "not-a-url"


# ===================================================================
# Retry-After on the direct-URL path
# ===================================================================


def _throttled_direct_client(
    monkeypatch, header_value: str, attempts: int
) -> list[float]:
    """Serve one 429 carrying *header_value*, then 200; record the sleeps.

    Returns the list the sleeps are appended to (already installed on
    ``asyncio.sleep`` inside the manager module).
    """
    served = {"count": 0}
    slept: list[float] = []

    def handler(url):
        served["count"] += 1
        if served["count"] == 1:
            return _FakeResponse(
                status_code=429,
                headers={"Retry-After": header_value},
            )
        return _FakeResponse(text="recovered")

    _patch_url_guard(monkeypatch)
    monkeypatch.setattr(
        "src.sources.manager.httpx.AsyncClient",
        _streaming_client(handler),
    )

    async def fake_sleep(seconds):
        slept.append(seconds)

    monkeypatch.setattr("src.sources.manager.asyncio.sleep", fake_sleep)
    # attempts is applied by the caller; kept in the signature so every caller
    # of this helper states the retry budget it exercises.
    assert attempts >= 2
    return slept


class TestDirectUrlRetryAfter:
    """A 408/429 must be retried after the delay its Retry-After asks for.

    github.py has always honoured the header; the direct-URL path ignored it
    and retried a throttled third-party mirror as fast as the backoff allowed,
    which is how one shared index ends up blocking the run's egress.
    """

    def test_delta_seconds_retry_after_is_honoured(self, tmp_path, monkeypatch) -> None:
        sm = _manager(tmp_path)
        slept = _throttled_direct_client(monkeypatch, "12", attempts=2)

        result = asyncio.run(
            sm._fetch_direct_url("https://example.com/f.txt", attempts=2),
        )
        assert result == "recovered"
        # The parsed 12s (plus bounded jitter) is used, not the 2s backoff.
        assert len(slept) == 1
        assert 12.0 <= slept[0] <= 12.0 * (1.0 + manager_module._RETRY_JITTER)

    def test_http_date_retry_after_is_honoured(self, tmp_path, monkeypatch) -> None:
        """The RFC 7231 date form is parsed, not treated as garbage."""
        sm = _manager(tmp_path)
        future = time.time() + 20
        slept = _throttled_direct_client(
            monkeypatch, formatdate(timeval=future, usegmt=False), attempts=2
        )

        result = asyncio.run(
            sm._fetch_direct_url("https://example.com/f.txt", attempts=2),
        )
        assert result == "recovered"
        assert 10 <= slept[0] <= 30

    def test_malformed_retry_after_falls_back_to_backoff(
        self, tmp_path, monkeypatch
    ) -> None:
        sm = _manager(tmp_path)
        slept = _throttled_direct_client(monkeypatch, "soon", attempts=2)

        result = asyncio.run(
            sm._fetch_direct_url("https://example.com/f.txt", attempts=2),
        )
        assert result == "recovered"
        # Plain exponential backoff (2s for the first retry) with jitter.
        assert 2.0 <= slept[0] <= 2.0 * (1.0 + manager_module._RETRY_JITTER)

    def test_hostile_retry_after_fails_fast(self, tmp_path, monkeypatch) -> None:
        """>300s is refused instead of parking the whole job on a mirror."""
        sm = _manager(tmp_path)
        slept = _throttled_direct_client(monkeypatch, "3600", attempts=2)

        with pytest.raises(GitHubRateLimitError, match="300s cap"):
            asyncio.run(
                sm._fetch_direct_url("https://example.com/f.txt", attempts=2),
            )
        # Fail fast means no backoff was ever slept on.
        assert slept == []

    def test_retry_after_delay_stays_capped(self, tmp_path, monkeypatch) -> None:
        """A 120s ask is clamped to the shared 30s cap, never taken raw."""
        sm = _manager(tmp_path)
        slept = _throttled_direct_client(monkeypatch, "120", attempts=2)

        result = asyncio.run(
            sm._fetch_direct_url("https://example.com/f.txt", attempts=2),
        )
        assert result == "recovered"
        assert 1.0 <= slept[0] <= 30.0 * (1.0 + manager_module._RETRY_JITTER)

    def test_direct_url_attempts_are_capped(self, tmp_path, monkeypatch) -> None:
        sm = _manager(tmp_path)
        calls: list[str] = []

        async def always_fail(_client, url, _headers):
            calls.append(url)
            raise httpx.ConnectError("always fails")

        async def fake_sleep(_seconds):
            return None

        monkeypatch.setattr(SourceManager, "_get_validated", always_fail)
        monkeypatch.setattr(manager_module.asyncio, "sleep", fake_sleep)

        with pytest.raises(httpx.ConnectError, match="always fails"):
            asyncio.run(
                sm._fetch_direct_url("https://example.com/f.txt", attempts=1000)
            )
        assert len(calls) == 10

    def test_status_without_retry_after_keeps_the_backoff(
        self, tmp_path, monkeypatch
    ) -> None:
        """A 500 with no header still uses the plain exponential backoff."""
        sm = _manager(tmp_path)
        served = {"count": 0}
        slept: list[float] = []

        def handler(url):
            served["count"] += 1
            if served["count"] == 1:
                return _FakeResponse(status_code=500)
            return _FakeResponse(text="recovered")

        _patch_url_guard(monkeypatch)
        monkeypatch.setattr(
            "src.sources.manager.httpx.AsyncClient",
            _streaming_client(handler),
        )

        async def fake_sleep(seconds):
            slept.append(seconds)

        monkeypatch.setattr("src.sources.manager.asyncio.sleep", fake_sleep)

        result = asyncio.run(
            sm._fetch_direct_url("https://example.com/f.txt", attempts=2),
        )
        assert result == "recovered"
        assert 2.0 <= slept[0] <= 2.0 * (1.0 + manager_module._RETRY_JITTER)


# ===================================================================
# _fetch_url_list
# ===================================================================


class TestFetchUrlList:
    def test_missing_url(self, tmp_path) -> None:
        sm = SourceManager(
            sources_file=_empty_sources_file(tmp_path),
            settings_file=_empty_settings_file(tmp_path),
        )

        result = asyncio.run(
            sm._fetch_url_list(
                {"name": "no-url"},
                "no-url",
                DEFAULT_LIST_TYPE,
                None,
            )
        )
        assert result.ok is False
        assert "missing url" in result.error

    def test_duplicate_filenames_are_disambiguated(self, tmp_path, monkeypatch) -> None:
        """Two URLs sharing one basename (or a source-wide filename) survive."""
        sm = SourceManager(
            sources_file=_empty_sources_file(tmp_path),
            settings_file=_empty_settings_file(tmp_path),
        )

        async def fake_direct(url, **kw):
            if str(url).endswith("index.txt"):
                return "\n".join(
                    [
                        "https://a.example.com/f.txt",
                        "https://b.example.com/f.txt",
                        "https://c.example.com/f.txt",
                    ]
                )
            return f"content of {url}"

        monkeypatch.setattr(sm, "_fetch_direct_url", fake_direct)

        result = asyncio.run(
            sm._fetch_url_list(
                {
                    "name": "dup",
                    "url": "https://example.com/index.txt",
                    "filename": "same.txt",
                    "max_files": 3,
                    "max_concurrent_urls": 2,
                },
                "dup",
                DEFAULT_LIST_TYPE,
                None,
            )
        )
        assert result.ok is True
        names = [name for name, _content in result.files]
        assert len(names) == len(set(names)) == 3
        assert names[0] == "same.txt"
        assert names[1] == "same_1.txt"
        assert names[2] == "same_2.txt"

    def test_redirect_without_location_is_not_success(
        self, tmp_path, monkeypatch
    ) -> None:
        """A 3xx without Location must fail the hop, not yield an empty body."""
        import httpx as httpx_mod

        sm = SourceManager(
            sources_file=_empty_sources_file(tmp_path),
            settings_file=_empty_settings_file(tmp_path),
        )

        class _FakeResp:
            status_code = 302
            headers: dict[str, str] = {}

            def raise_for_status(self) -> None:
                return None  # 3xx is a no-op, like real httpx

        class _FakeStreamCtx:
            async def __aenter__(self) -> _FakeResp:
                return _FakeResp()

            async def __aexit__(self, *exc: object) -> None:
                return None

        class _FakePinned:
            connect_urls = ("https://r.example/file.txt",)
            host_header = "r.example"
            extensions: dict[str, str] = {}
            reuse_headers: dict[str, str] = {}

        async def fake_pin(url):
            return _FakePinned()

        def fake_stream(*args, **kwargs):
            return _FakeStreamCtx()

        monkeypatch.setattr(SourceManager, "_pin_public_target", staticmethod(fake_pin))
        monkeypatch.setattr(httpx_mod.AsyncClient, "stream", fake_stream)

        with pytest.raises(ValueError, match="without a Location header"):
            asyncio.run(sm._fetch_direct_url("https://r.example/file.txt", attempts=1))

    def test_empty_index(self, tmp_path, monkeypatch) -> None:
        sm = SourceManager(
            sources_file=_empty_sources_file(tmp_path),
            settings_file=_empty_settings_file(tmp_path),
        )

        async def fake_direct(url, **kw):
            return ""

        monkeypatch.setattr(sm, "_fetch_direct_url", fake_direct)

        result = asyncio.run(
            sm._fetch_url_list(
                {"name": "empty-index", "url": "https://example.com/index.txt"},
                "empty-index",
                DEFAULT_LIST_TYPE,
                None,
            )
        )
        assert result.ok is False
        assert "empty or not found" in result.error

    def test_no_valid_urls(self, tmp_path, monkeypatch) -> None:
        sm = SourceManager(
            sources_file=_empty_sources_file(tmp_path),
            settings_file=_empty_settings_file(tmp_path),
        )

        async def fake_direct(url, **kw):
            return "# just a comment\n// another comment\nnot-a-url"

        monkeypatch.setattr(sm, "_fetch_direct_url", fake_direct)

        result = asyncio.run(
            sm._fetch_url_list(
                {"name": "no-urls", "url": "https://example.com/index.txt"},
                "no-urls",
                DEFAULT_LIST_TYPE,
                None,
            )
        )
        assert result.ok is False
        assert "contains no valid URLs" in result.error

    def test_successful_fetch(self, tmp_path, monkeypatch) -> None:
        sm = SourceManager(
            sources_file=_empty_sources_file(tmp_path),
            settings_file=_empty_settings_file(tmp_path),
        )

        index_text = "\n".join(
            [
                "# comment",
                "https://example.com/a.txt",
                "https://example.com/b.txt",
                "not-a-url",
            ]
        )
        fetched = {
            "https://example.com/a.txt": "content-a",
            "https://example.com/b.txt": "content-b",
        }

        async def fake_direct(url, **kw):
            if url == "https://example.com/index.txt":
                return index_text
            return fetched.get(url, "")

        monkeypatch.setattr(sm, "_fetch_direct_url", fake_direct)

        result = asyncio.run(
            sm._fetch_url_list(
                {
                    "name": "test-list",
                    "url": "https://example.com/index.txt",
                    "list_type": "blacklist",
                },
                "test-list",
                "blacklist",
                None,
            )
        )
        assert result.ok is True
        assert len(result.files) == 2
        assert result.list_type == "blacklist"

    def test_all_fetches_fail(self, tmp_path, monkeypatch) -> None:
        sm = SourceManager(
            sources_file=_empty_sources_file(tmp_path),
            settings_file=_empty_settings_file(tmp_path),
        )

        async def fake_direct(url, **kw):
            if "index" in url:
                return "\nhttps://example.com/a.txt\nhttps://example.com/b.txt"
            return ""

        monkeypatch.setattr(sm, "_fetch_direct_url", fake_direct)

        result = asyncio.run(
            sm._fetch_url_list(
                {"name": "all-fail", "url": "https://example.com/index.txt"},
                "all-fail",
                DEFAULT_LIST_TYPE,
                None,
            )
        )
        assert result.ok is False
        assert "none returned content" in result.error

    def test_date_token_replacement(self, tmp_path, monkeypatch) -> None:
        """Date tokens use a frozen clock — comparing against a second
        datetime.now() flakes across a month/year boundary."""
        import datetime as datetime_module

        sm = SourceManager(
            sources_file=_empty_sources_file(tmp_path),
            settings_file=_empty_settings_file(tmp_path),
        )

        class _FrozenDatetime(datetime_module.datetime):
            @classmethod
            def now(cls, tz=None):
                return cls(2024, 3, 7, 12, 0, 0, tzinfo=tz)

        # _fetch_url_list does `from datetime import datetime` at call time, so
        # patching the attribute on the module is what it picks up.
        monkeypatch.setattr(datetime_module, "datetime", _FrozenDatetime)

        expected_url = "https://example.com/2024/03/data.txt"

        captured = []

        async def fake_direct(url, **kw):
            captured.append(url)
            if "index" in url:
                return "https://example.com/{YYYY}/{MM}/data.txt"
            return "content"

        monkeypatch.setattr(sm, "_fetch_direct_url", fake_direct)

        result = asyncio.run(
            sm._fetch_url_list(
                {"name": "date-test", "url": "https://example.com/index.txt"},
                "date-test",
                DEFAULT_LIST_TYPE,
                None,
            )
        )
        assert result.ok is True
        # Second call should have resolved the date tokens
        assert any(expected_url in c for c in captured)

    def test_url_list_with_exception_in_fetch(self, tmp_path, monkeypatch) -> None:
        sm = SourceManager(
            sources_file=_empty_sources_file(tmp_path),
            settings_file=_empty_settings_file(tmp_path),
        )

        async def fake_direct(url, **kw):
            if "index" in url:
                return "\nhttps://example.com/a.txt\nhttps://example.com/b.txt"
            raise httpx.ConnectError("fail")

        monkeypatch.setattr(sm, "_fetch_direct_url", fake_direct)

        async def fake_sleep(_secs):
            pass

        monkeypatch.setattr("src.sources.manager.asyncio.sleep", fake_sleep)

        result = asyncio.run(
            sm._fetch_url_list(
                {"name": "partial-fail", "url": "https://example.com/index.txt"},
                "partial-fail",
                DEFAULT_LIST_TYPE,
                None,
            )
        )
        assert result.ok is False
        assert "none returned content" in result.error

    def test_deduplication(self, tmp_path, monkeypatch) -> None:
        sm = SourceManager(
            sources_file=_empty_sources_file(tmp_path),
            settings_file=_empty_settings_file(tmp_path),
        )

        async def fake_direct(url, **kw):
            if "index" in url:
                return "\n".join(
                    [
                        "https://example.com/a.txt",
                        "https://example.com/a.txt",  # duplicate
                    ]
                )
            return "content"

        monkeypatch.setattr(sm, "_fetch_direct_url", fake_direct)

        result = asyncio.run(
            sm._fetch_url_list(
                {
                    "name": "dedup",
                    "url": "https://example.com/index.txt",
                    "max_files": 200,
                },
                "dedup",
                DEFAULT_LIST_TYPE,
                None,
            )
        )
        # Should have deduplicated to 1 file
        assert len(result.files) == 1

    def test_url_list_drops_private_urls(self, tmp_path, monkeypatch, caplog) -> None:
        """A loopback URL listed in an untrusted index is never requested."""
        caplog.set_level("WARNING")
        sm = SourceManager(
            sources_file=_empty_sources_file(tmp_path),
            settings_file=_empty_settings_file(tmp_path),
        )
        index = "\n".join(
            [
                "http://127.0.0.1:9200/_cat/indices",
                "http://169.254.169.254/latest/meta-data/",
                "https://example.com/good.txt",
            ]
        )
        requested: list[str] = []

        def handler(url):
            if url.endswith("index.txt"):
                return _FakeResponse(text=index)
            return _FakeResponse(text="vless://ok")

        _patch_url_guard(monkeypatch, blocked={"127.0.0.1", "169.254.169.254"})
        monkeypatch.setattr(
            "src.sources.manager.httpx.AsyncClient",
            _streaming_client(handler, requested),
        )

        result = asyncio.run(
            sm._fetch_url_list(
                {"name": "index", "url": "https://example.com/index.txt"},
                "index",
                DEFAULT_LIST_TYPE,
                None,
            )
        )
        assert result.ok is True
        assert result.files == [("good.txt", "vless://ok")]
        assert requested == [
            f"https://{PUBLIC_IP}/index.txt",
            f"https://{PUBLIC_IP}/good.txt",
        ]
        assert "Dropped non-public source url" in caplog.text

    def test_url_list_keeps_commas_inside_urls(self, tmp_path, monkeypatch) -> None:
        """A comma is a legal URL character: only a comma BEFORE another
        scheme:// splits a line into two URLs. The old blanket
        replace(",", " ") truncated "…/list?alpn=h3,h2" and silently fetched
        the wrong address."""
        sm = SourceManager(
            sources_file=_empty_sources_file(tmp_path),
            settings_file=_empty_settings_file(tmp_path),
        )
        index = "\n".join(
            [
                "https://example.com/list?alpn=h3,h2",
                "https://example.com/path,with,commas.txt",
            ]
        )
        requested: list[str] = []

        def handler(url):
            if url.endswith("index.txt"):
                return _FakeResponse(text=index)
            return _FakeResponse(text="vless://ok")

        _patch_url_guard(monkeypatch, blocked=set())
        monkeypatch.setattr(
            "src.sources.manager.httpx.AsyncClient",
            _streaming_client(handler, requested),
        )

        result = asyncio.run(
            sm._fetch_url_list(
                {"name": "index", "url": "https://example.com/index.txt"},
                "index",
                DEFAULT_LIST_TYPE,
                None,
            )
        )
        assert result.ok is True
        assert result.files == [
            ("list", "vless://ok"),
            ("path,with,commas.txt", "vless://ok"),
        ]
        assert requested == [
            f"https://{PUBLIC_IP}/index.txt",
            f"https://{PUBLIC_IP}/list?alpn=h3,h2",
            f"https://{PUBLIC_IP}/path,with,commas.txt",
        ]

    def test_url_list_parses_every_url_on_a_line(self, tmp_path, monkeypatch) -> None:
        """A line can hold several URLs; the old ``break`` kept only the first.

        The comma splitter exists precisely for "a.txt,b.txt", and it was dead
        code: the inner loop stopped at the first valid candidate, so the
        second URL — and every listed URL after a label on the same line — was
        silently dropped.
        """
        sm = SourceManager(
            sources_file=_empty_sources_file(tmp_path),
            settings_file=_empty_settings_file(tmp_path),
        )
        index = "\n".join(
            [
                "https://example.com/a.txt,https://example.com/b.txt",
                "URL: https://example.com/c.txt https://example.com/d.txt",
                "https://example.com/e.txt ,https://example.com/f.txt",
                "https://example.com/g.txt,",
            ]
        )
        requested: list[str] = []

        def handler(url):
            if url.endswith("index.txt"):
                return _FakeResponse(text=index)
            return _FakeResponse(text="vless://ok")

        _patch_url_guard(monkeypatch, blocked=set())
        monkeypatch.setattr(
            "src.sources.manager.httpx.AsyncClient",
            _streaming_client(handler, requested),
        )

        result = asyncio.run(
            sm._fetch_url_list(
                {"name": "index", "url": "https://example.com/index.txt"},
                "index",
                DEFAULT_LIST_TYPE,
                None,
            )
        )
        assert result.ok is True
        # All seven listed URLs, and the trailing comma never joined a path.
        assert sorted(name for name, _ in result.files) == [
            "a.txt",
            "b.txt",
            "c.txt",
            "d.txt",
            "e.txt",
            "f.txt",
            "g.txt",
        ]
        assert f"https://{PUBLIC_IP}/g.txt" in requested
        assert not any(url.endswith(",") for url in requested)

    def test_trailing_comma_is_trimmed_but_inner_commas_survive(
        self, tmp_path, monkeypatch
    ) -> None:
        """Separators are trimmed at the ends only."""
        assert (
            manager_module._trim_url_candidate("https://example.com/a.txt,")
            == "https://example.com/a.txt"
        )
        assert (
            manager_module._trim_url_candidate(",https://example.com/a.txt;")
            == "https://example.com/a.txt"
        )
        assert (
            manager_module._trim_url_candidate("  https://example.com/list?a=1,2  ")
            == "https://example.com/list?a=1,2"
        )
        assert (
            manager_module._trim_url_candidate("https://example.com/p,q.txt")
            == "https://example.com/p,q.txt"
        )
        assert manager_module._trim_url_candidate(" , ") == ""


class TestUrlListBudgetStopsDownloads:
    """A rejected charge must stop the download loop, not just the file.

    ``SourceBudget.charge`` is all-or-nothing, so a rejection leaves every
    counter untouched. Nothing then told the fetch loop to stop: with the
    shipped defaults (max_files_per_source=200, MAX_DOWNLOAD_BYTES=12 MiB) a
    single index kept pulling 12 MiB bodies that were all discarded — ~2.4 GB
    of third-party traffic for a source that retained nothing.
    """

    def test_rejected_listed_content_stops_the_remaining_downloads(
        self, tmp_path, monkeypatch
    ) -> None:
        index = "\n".join(f"https://example.com/{i}.txt" for i in range(50))
        body = "x" * 40
        sm = SourceManager(
            sources_file=_empty_sources_file(tmp_path),
            settings_file=_budget_settings_file(tmp_path),
        )
        # Room for the index, one listed body and one spare byte: the SECOND
        # body does not fit, so exhaust() — not the ceiling — stops the loop.
        sm.settings = {"sources": {"max_bytes_per_source": len(index) + len(body) + 1}}
        fetched: list[str] = []

        async def fake_direct(url, **_kwargs):
            url = str(url)
            if url.endswith("index.txt"):
                return index
            fetched.append(url)
            return body

        monkeypatch.setattr(sm, "_fetch_direct_url", fake_direct)
        result = asyncio.run(
            sm._fetch_url_list(
                {
                    "name": "listed",
                    "url": "https://example.com/index.txt",
                    "max_concurrent_urls": 1,
                },
                "listed",
                DEFAULT_LIST_TYPE,
                None,
            )
        )

        # The second body is rejected, and the 48 URLs after it are never
        # requested at all — the rejection spends the budget.
        assert len(fetched) == 2
        assert result.error is None
        assert result.files == [("0.txt", body)]
        # Only what was actually retained is charged — and the run budget is
        # untouched, so later sources keep their own budget.
        assert sm._run_budget.files_used == 2
        assert sm._run_budget.bytes_used == len(index) + len(body)

    def test_earlier_source_exhaustion_does_not_stop_later_sources(
        self, tmp_path, monkeypatch
    ) -> None:
        """The documented isolation survives: exhaust() spends only the source.

        One source blowing its ceiling must not end the run for the sources
        fetched after it, so the per-source budget is spent while the shared
        run budget keeps the headroom the next source needs.
        """
        sources_file = tmp_path / "sources.json"
        sources_file.write_text(
            json.dumps(
                {
                    "sources": [
                        {
                            "name": "greedy",
                            "type": "url-list",
                            "url": "https://example.com/index.txt",
                            "enabled": True,
                        },
                        {
                            "name": "after",
                            "type": "url",
                            "url": "https://example.com/after.txt",
                            "enabled": True,
                        },
                    ]
                }
            ),
            encoding="utf-8",
        )
        sm = SourceManager(
            sources_file=str(sources_file),
            settings_file=_budget_settings_file(
                tmp_path,
                max_bytes_per_source=200,
                max_bytes_per_run=10_000,
                max_files_per_source=100,
            ),
        )

        async def fake_direct(url, **_kwargs):
            url = str(url)
            if url.endswith("index.txt"):
                return "\n".join(f"https://example.com/{i}.txt" for i in range(50))
            if url.endswith("after.txt"):
                return "vless://after"
            return "x" * 100

        monkeypatch.setattr(sm, "_fetch_direct_url", fake_direct)
        results = asyncio.run(sm.fetch_all())

        assert [result.source_name for result in results] == ["greedy", "after"]
        # The second source still fetched and retained its content.
        assert results[1].ok is True
        assert results[1].files == [("after.txt", "vless://after")]

    def test_exhausted_file_budget_stops_scheduling(
        self, tmp_path, monkeypatch
    ) -> None:
        """No URL is fetched once the file ceiling is reached."""
        sm = SourceManager(
            sources_file=_empty_sources_file(tmp_path),
            settings_file=_budget_settings_file(
                tmp_path,
                # Index + two listed files is the whole budget.
                max_files_per_source=3,
                max_files_per_run=100,
            ),
        )
        index = "\n".join(f"https://example.com/{i}.txt" for i in range(40))
        fetched: list[str] = []

        async def fake_direct(url, **_kwargs):
            url = str(url)
            if url.endswith("index.txt"):
                return index
            fetched.append(url)
            return "x"

        monkeypatch.setattr(sm, "_fetch_direct_url", fake_direct)
        result = asyncio.run(
            sm._fetch_url_list(
                {
                    "name": "listed",
                    "url": "https://example.com/index.txt",
                    "max_concurrent_urls": 1,
                },
                "listed",
                DEFAULT_LIST_TYPE,
                None,
            )
        )

        # Index consumed one file slot, so only two listed URLs were fetched
        # and the 38 remaining ones were never even requested.
        assert len(fetched) == 2
        assert result.ok is True
        assert sm._run_budget.files_used == 3


# ===================================================================
# SourceResult properties
# ===================================================================


class TestSourceResult:
    def test_ok_property(self) -> None:
        assert SourceResult(source_name="a", error=None).ok is True
        assert SourceResult(source_name="a", error="fail").ok is False
        assert SourceResult(source_name="a", files=[], error=None).ok is True

    def test_default_values(self) -> None:
        r = SourceResult(source_name="test")
        assert r.files == []
        assert r.error is None
        assert r.list_type == DEFAULT_LIST_TYPE
        assert r.default_country is None


# ===================================================================
# _source_default_country
# ===================================================================


class TestSourceDefaultCountry:
    def test_valid_two_letter_code(self) -> None:
        assert SourceManager._source_default_country({"default_country": "DE"}) == "DE"
        assert SourceManager._source_default_country({"default_country": "ru"}) == "RU"

    def test_none_returns_none(self) -> None:
        assert SourceManager._source_default_country({}) is None
        assert SourceManager._source_default_country({"default_country": None}) is None

    def test_invalid_code_returns_none(self) -> None:
        assert SourceManager._source_default_country({"default_country": "USA"}) is None
        assert SourceManager._source_default_country({"default_country": ""}) is None
        assert SourceManager._source_default_country({"default_country": "12"}) is None
        # A 2-letter string that is not a supported ISO code is also rejected:
        # stamping it onto Config.country would leak into location files.
        assert SourceManager._source_default_country({"default_country": "XX"}) is None

    def test_error_branch_keeps_the_declared_default_country(
        self, tmp_path, monkeypatch
    ) -> None:
        """A failing fetch still reports the hint its source declared.

        The parse stage reads ``default_country`` off the result, so dropping
        it in the exception branch turned "this source failed" into "this
        source has no country" for the one path where the operator most wants
        to know which source it was.
        """
        sm = SourceManager(
            sources_file=_empty_sources_file(tmp_path),
            settings_file=_budget_settings_file(tmp_path),
        )

        async def _boom(*_args: object, **_kwargs: object) -> str:
            raise RuntimeError("upstream is down")

        monkeypatch.setattr(sm, "_github", type("GH", (), {"fetch_file": _boom})())
        result = asyncio.run(
            sm.fetch_source(
                {
                    "name": "declared",
                    "type": "subscription",
                    "owner": "o",
                    "repo": "r",
                    "path": "sub.txt",
                    "default_country": "de",
                },
            ),
        )
        assert result.ok is False
        assert result.error is not None
        assert result.default_country == "DE"

    def test_error_branch_before_the_hint_is_read_still_builds(
        self, tmp_path, monkeypatch
    ) -> None:
        """A failure while resolving the hint must not raise ``NameError``."""
        sm = SourceManager(
            sources_file=_empty_sources_file(tmp_path),
            settings_file=_budget_settings_file(tmp_path),
        )
        monkeypatch.setattr(
            sm,
            "_source_default_country",
            staticmethod(lambda _source: 1 / 0),
        )
        result = asyncio.run(
            sm.fetch_source(
                {
                    "name": "bad-hint",
                    "type": "subscription",
                    "owner": "o",
                    "repo": "r",
                    "path": "sub.txt",
                },
            ),
        )
        assert result.ok is False
        assert result.default_country is None


# ===================================================================
# _int_source_value / _float_source_value
# ===================================================================


class TestSourceValueHelpers:
    def test_int_source_value_valid(self) -> None:
        assert SourceManager._int_source_value({"max_files": 42}, "max_files", 10) == 42
        assert (
            SourceManager._int_source_value({"max_files": "42"}, "max_files", 10) == 42
        )

    def test_int_source_value_default(self) -> None:
        assert SourceManager._int_source_value({}, "missing", 10) == 10

    def test_int_source_value_bool_rejected(self) -> None:
        # bool is subclass of int, but should be rejected
        assert (
            SourceManager._int_source_value({"max_files": False}, "max_files", 10) == 10
        )
        assert (
            SourceManager._int_source_value({"max_files": True}, "max_files", 10) == 10
        )

    def test_int_source_value_invalid_type(self) -> None:
        assert (
            SourceManager._int_source_value(
                {"max_files": "not-a-number"}, "max_files", 5
            )
            == 5
        )
        assert SourceManager._int_source_value({"max_files": None}, "max_files", 5) == 5

    def test_int_source_value_minimum(self) -> None:
        assert SourceManager._int_source_value({"x": 0}, "x", 1, minimum=1) == 1

    def test_float_source_value_valid(self) -> None:
        assert (
            SourceManager._float_source_value({"timeout": 30.5}, "timeout", 10.0)
            == 30.5
        )
        assert (
            SourceManager._float_source_value({"timeout": "30.5"}, "timeout", 10.0)
            == 30.5
        )

    def test_float_source_value_default(self) -> None:
        assert SourceManager._float_source_value({}, "missing", 15.0) == 15.0

    def test_float_source_value_bool_rejected(self) -> None:
        assert (
            SourceManager._float_source_value({"timeout": False}, "timeout", 10.0)
            == 10.0
        )

    def test_float_source_value_invalid(self) -> None:
        assert (
            SourceManager._float_source_value({"timeout": "bad"}, "timeout", 5.0) == 5.0
        )
        assert (
            SourceManager._float_source_value({"timeout": None}, "timeout", 5.0) == 5.0
        )


# ===================================================================
# _filter_files — additional edge cases
# ===================================================================


class TestFilterFiles:
    def test_exclude_files_by_basename(self) -> None:
        files = [
            ("dir/a.txt", "x"),
            ("dir/b.txt", "y"),
        ]
        result = SourceManager._filter_files({"exclude_files": ["a.txt"]}, files)
        assert result == [("dir/b.txt", "y")]

    def test_include_full_path(self) -> None:
        files = [
            ("subdir/file.txt", "x"),
            ("other/file.txt", "y"),
        ]
        result = SourceManager._filter_files(
            {"include_files": ["subdir/file.txt"]}, files
        )
        assert result == [("subdir/file.txt", "x")]

    def test_include_basename(self) -> None:
        files = [
            ("a/b/data.txt", "x"),
            ("c/d/data.txt", "y"),
        ]
        result = SourceManager._filter_files({"include_files": ["data.txt"]}, files)
        assert result == files  # both match by basename

    def test_exclude_basename(self) -> None:
        files = [
            ("a/keep.txt", "x"),
            ("b/drop.txt", "y"),
        ]
        result = SourceManager._filter_files({"exclude_files": ["drop.txt"]}, files)
        assert result == [("a/keep.txt", "x")]


# ===================================================================
# aclose / async context manager
# ===================================================================


class TestLifecycle:
    def test_aclose(self, tmp_path) -> None:
        sm = SourceManager(
            sources_file=_empty_sources_file(tmp_path),
            settings_file=_empty_settings_file(tmp_path),
        )
        # Should not crash
        asyncio.run(sm.aclose())

    def test_async_context_manager(self, tmp_path) -> None:
        # Named `_body`, not `test`: pytest never collects a nested function, so
        # a helper called `test` here reads like a test that is silently not
        # running.
        async def _body() -> None:
            async with SourceManager(
                sources_file=_empty_sources_file(tmp_path),
                settings_file=_empty_settings_file(tmp_path),
            ) as sm:
                assert sm is not None

        asyncio.run(_body())


# ===================================================================
# Connection pinning (SSRF / DNS rebinding)
# ===================================================================


def _manager(tmp_path) -> SourceManager:
    return SourceManager(
        sources_file=_empty_sources_file(tmp_path),
        settings_file=_empty_settings_file(tmp_path),
    )


class TestConnectionPinning:
    """The request must go to the address the guard approved, not to the name."""

    def test_request_uses_the_validated_address_with_host_and_sni(
        self, tmp_path, monkeypatch
    ) -> None:
        sm = _manager(tmp_path)
        calls: list[dict] = []
        _patch_url_guard(monkeypatch)
        monkeypatch.setattr(
            "src.sources.manager.httpx.AsyncClient",
            _streaming_client(lambda url: _FakeResponse(text="body"), calls=calls),
        )

        assert asyncio.run(sm._fetch_direct_url("https://example.com/f.txt")) == "body"
        assert calls[0]["url"] == f"https://{PUBLIC_IP}/f.txt"
        assert calls[0]["headers"]["Host"] == "example.com"
        # TLS still negotiates and verifies against the hostname.
        assert calls[0]["extensions"] == {"sni_hostname": "example.com"}

    def test_rebinding_after_the_check_cannot_move_the_connection(
        self, tmp_path, monkeypatch
    ) -> None:
        """Regression: the guard judged the name, httpx resolved it again.

        A source URL whose DNS answers public once and ``127.0.0.1`` the next
        time (TTL 0) used to be validated on the first answer and connected on
        the second. Only one lookup happens now and its result is what the
        connection uses, so the later answer has nothing to poison.
        """
        sm = _manager(tmp_path)
        answers = [[PUBLIC_IP], ["127.0.0.1"], ["127.0.0.1"]]
        lookups: list[str] = []

        async def rebinding_resolver(host: str, **kwargs) -> list[str]:
            lookups.append(host)
            return answers.pop(0) if answers else ["127.0.0.1"]

        monkeypatch.setattr(
            "src.sources.manager.resolve_global_ips",
            rebinding_resolver,
        )
        requested: list[str] = []

        def handler(url):
            if "127.0.0.1" in url:  # pragma: no cover - must never happen
                return _FakeResponse(text="internal data")
            return _FakeResponse(text="public data")

        monkeypatch.setattr(
            "src.sources.manager.httpx.AsyncClient",
            _streaming_client(handler, requested),
        )

        result = asyncio.run(sm._fetch_direct_url("https://example.com/f.txt"))
        assert result == "public data"
        assert requested == [f"https://{PUBLIC_IP}/f.txt"]
        assert lookups == ["example.com"]

    def test_port_is_preserved_in_url_and_host_header(
        self, tmp_path, monkeypatch
    ) -> None:
        sm = _manager(tmp_path)
        calls: list[dict] = []
        _patch_url_guard(monkeypatch)
        monkeypatch.setattr(
            "src.sources.manager.httpx.AsyncClient",
            _streaming_client(lambda url: _FakeResponse(text="ok"), calls=calls),
        )

        asyncio.run(sm._fetch_direct_url("http://example.com:8080/a?b=1"))
        assert calls[0]["url"] == f"http://{PUBLIC_IP}:8080/a?b=1"
        assert calls[0]["headers"]["Host"] == "example.com:8080"
        # Plain HTTP negotiates no TLS, so there is no SNI to carry.
        assert calls[0]["extensions"] == {}

    def test_ipv6_answer_is_bracketed(self, tmp_path, monkeypatch) -> None:
        sm = _manager(tmp_path)
        calls: list[dict] = []
        _patch_url_guard(monkeypatch, addresses=["2606:2800:220:1:248:1893:25c8:1946"])
        monkeypatch.setattr(
            "src.sources.manager.httpx.AsyncClient",
            _streaming_client(lambda url: _FakeResponse(text="ok"), calls=calls),
        )

        asyncio.run(sm._fetch_direct_url("https://example.com/f.txt"))
        assert calls[0]["url"] == "https://[2606:2800:220:1:248:1893:25c8:1946]/f.txt"

    def test_ipv6_literal_url_keeps_its_brackets(self, tmp_path, monkeypatch) -> None:
        sm = _manager(tmp_path)
        calls: list[dict] = []
        _patch_url_guard(monkeypatch, addresses=["2001:4860:4860::8888"])
        monkeypatch.setattr(
            "src.sources.manager.httpx.AsyncClient",
            _streaming_client(lambda url: _FakeResponse(text="ok"), calls=calls),
        )

        asyncio.run(sm._fetch_direct_url("https://[2001:4860:4860::8888]:8443/f.txt"))
        assert calls[0]["url"] == "https://[2001:4860:4860::8888]:8443/f.txt"
        assert calls[0]["headers"]["Host"] == "[2001:4860:4860::8888]:8443"

    def test_credentials_in_the_url_survive_pinning(
        self, tmp_path, monkeypatch
    ) -> None:
        """httpx turns URL userinfo into Basic auth — it must not be dropped."""
        sm = _manager(tmp_path)
        calls: list[dict] = []
        _patch_url_guard(monkeypatch)
        monkeypatch.setattr(
            "src.sources.manager.httpx.AsyncClient",
            _streaming_client(lambda url: _FakeResponse(text="ok"), calls=calls),
        )

        asyncio.run(sm._fetch_direct_url("https://user:pw@example.com/f.txt"))
        assert calls[0]["url"] == f"https://user:pw@{PUBLIC_IP}/f.txt"
        assert calls[0]["headers"]["Host"] == "example.com"

    def test_next_address_is_tried_when_the_first_is_unreachable(
        self, tmp_path, monkeypatch
    ) -> None:
        """Pinning must not lose the connector's walk over the address list.

        A host answering with an AAAA record first is normal; on an IPv4-only
        runner that address simply refuses and the A record still has to work.
        """
        sm = _manager(tmp_path)
        requested: list[str] = []
        _patch_url_guard(monkeypatch, addresses=["203.0.113.7", PUBLIC_IP])

        def handler(url):
            if "203.0.113.7" in url:
                raise httpx.ConnectError("network unreachable")
            return _FakeResponse(text="second address served it")

        monkeypatch.setattr(
            "src.sources.manager.httpx.AsyncClient",
            _streaming_client(handler, requested),
        )

        result = asyncio.run(sm._fetch_direct_url("https://example.com/f.txt"))
        assert result == "second address served it"
        assert requested == [
            "https://203.0.113.7/f.txt",
            f"https://{PUBLIC_IP}/f.txt",
        ]

    def test_all_addresses_unreachable_raises_the_last_error(
        self, tmp_path, monkeypatch
    ) -> None:
        sm = _manager(tmp_path)
        _patch_url_guard(monkeypatch, addresses=["203.0.113.7", PUBLIC_IP])

        def handler(url):
            raise httpx.ConnectError("network unreachable")

        monkeypatch.setattr(
            "src.sources.manager.httpx.AsyncClient",
            _streaming_client(handler),
        )

        with pytest.raises(httpx.ConnectError):
            asyncio.run(sm._fetch_direct_url("https://example.com/f.txt", attempts=1))

    def test_only_the_first_addresses_are_tried(self, tmp_path, monkeypatch) -> None:
        """A CDN answering with a dozen addresses must not multiply the wait."""
        sm = _manager(tmp_path)
        requested: list[str] = []
        _patch_url_guard(
            monkeypatch,
            addresses=[f"203.0.113.{n}" for n in range(1, 11)],
        )

        def handler(url):
            raise httpx.ConnectError("network unreachable")

        monkeypatch.setattr(
            "src.sources.manager.httpx.AsyncClient",
            _streaming_client(handler, requested),
        )

        with pytest.raises(httpx.ConnectError):
            asyncio.run(sm._fetch_direct_url("https://example.com/f.txt", attempts=1))
        assert len(requested) == manager_module._MAX_PINNED_ADDRESSES

    def test_unparsable_authority_is_refused_before_connecting(
        self, tmp_path, monkeypatch
    ) -> None:
        """An out-of-range port only raises when the port is actually read."""
        sm = _manager(tmp_path)
        requested: list[str] = []
        _patch_url_guard(monkeypatch)
        monkeypatch.setattr(
            "src.sources.manager.httpx.AsyncClient",
            _streaming_client(
                lambda url: _FakeResponse(text="never"),  # pragma: no cover
                requested,
            ),
        )

        with pytest.raises(ValueError, match="non-public url"):
            asyncio.run(sm._fetch_direct_url("https://example.com:99999/f.txt"))
        assert requested == []

    def test_redirect_to_a_non_http_scheme_is_refused(
        self, tmp_path, monkeypatch
    ) -> None:
        sm = _manager(tmp_path)
        _patch_url_guard(monkeypatch)
        monkeypatch.setattr(
            "src.sources.manager.httpx.AsyncClient",
            _streaming_client(
                lambda url: _FakeResponse(
                    status_code=302,
                    headers={"location": "file:///etc/passwd"},
                ),
            ),
        )

        with pytest.raises(ValueError, match="non-public url"):
            asyncio.run(sm._fetch_direct_url("https://example.com/redirect"))


# ===================================================================
# Process-wide download gate
# ===================================================================


class TestDownloadGate:
    def test_inflight_fetches_are_capped(self, tmp_path, monkeypatch) -> None:
        """Regression: 4 url-list sources x 20 URLs = 80 lookups at once.

        The resolver expects at most RESOLVER_CONCURRENCY lookups in flight;
        beyond that a lookup waits longer than its own timeout, comes back as
        unresolved, and the source is dropped as "non-public" although it is
        perfectly public. The same ceiling bounds how many 12 MB bodies can be
        buffered at once.
        """
        sm = _manager(tmp_path)
        wanted = manager_module.MAX_INFLIGHT_DOWNLOADS + 30
        state = {"active": 0, "peak": 0}

        async def counting_resolver(host: str, **kwargs) -> list[str]:
            state["active"] += 1
            state["peak"] = max(state["peak"], state["active"])
            for _ in range(3):
                await asyncio.sleep(0)
            state["active"] -= 1
            return [PUBLIC_IP]

        monkeypatch.setattr(
            "src.sources.manager.resolve_global_ips",
            counting_resolver,
        )
        monkeypatch.setattr(
            "src.sources.manager.httpx.AsyncClient",
            _streaming_client(lambda url: _FakeResponse(text="ok")),
        )

        async def run_all():
            return await asyncio.gather(
                *[
                    sm._fetch_direct_url(f"https://example.com/{n}.txt")
                    for n in range(wanted)
                ]
            )

        results = asyncio.run(run_all())
        assert results == ["ok"] * wanted
        assert state["peak"] <= manager_module.MAX_INFLIGHT_DOWNLOADS
        assert state["peak"] > 1

    def test_each_event_loop_gets_its_own_gate(self, tmp_path, monkeypatch) -> None:
        """A semaphore bound to a finished loop must not leak into the next run."""
        sm = _manager(tmp_path)
        _patch_url_guard(monkeypatch)
        monkeypatch.setattr(
            "src.sources.manager.httpx.AsyncClient",
            _streaming_client(lambda url: _FakeResponse(text="ok")),
        )

        async def run_many():
            return await asyncio.gather(
                *[
                    sm._fetch_direct_url(f"https://example.com/{n}.txt")
                    for n in range(manager_module.MAX_INFLIGHT_DOWNLOADS + 5)
                ]
            )

        assert asyncio.run(run_many())[0] == "ok"
        assert asyncio.run(run_many())[0] == "ok"


# ===================================================================
# Per-source timeout / attempts
# ===================================================================


class TestPerSourceFetchOptions:
    """timeout/attempts are documented per source and must reach every fetch."""

    @staticmethod
    def _record(sm, monkeypatch) -> list[tuple[str, dict]]:
        calls: list[tuple[str, dict]] = []

        async def fake_direct(url, **kwargs):
            calls.append((url, kwargs))
            return "https://example.com/listed.txt" if "index" in url else "vless://ok"

        monkeypatch.setattr(sm, "_fetch_direct_url", fake_direct)
        return calls

    def test_url_list_index_honours_the_configured_timeout(
        self, tmp_path, monkeypatch
    ) -> None:
        """Regression: the index ignored ``timeout`` and used 30s x 3 attempts.

        With DOWNLOAD_TIMEOUT_FACTOR that is minutes per source on a hung
        mirror, for an operator who had capped that source at 10s.
        """
        sm = _manager(tmp_path)
        calls = self._record(sm, monkeypatch)

        result = asyncio.run(
            sm._fetch_url_list(
                {
                    "name": "idx",
                    "url": "https://example.com/index.txt",
                    "timeout": 10,
                    "attempts": 2,
                },
                "idx",
                DEFAULT_LIST_TYPE,
                None,
            )
        )
        assert result.ok is True
        assert calls[0] == (
            "https://example.com/index.txt",
            {"timeout": 10.0, "attempts": 2},
        )
        # The URLs listed inside it keep getting the same settings
        # (plus the batch-shared httpx client introduced with client reuse).
        assert calls[1][1]["timeout"] == 10.0
        assert calls[1][1]["attempts"] == 2
        assert calls[1][1].get("client") is not None

    def test_url_list_without_overrides_passes_none(
        self, tmp_path, monkeypatch
    ) -> None:
        """Unset knobs leave _fetch_direct_url's own defaults in charge."""
        sm = _manager(tmp_path)
        calls = self._record(sm, monkeypatch)

        asyncio.run(
            sm._fetch_url_list(
                {"name": "idx", "url": "https://example.com/index.txt"},
                "idx",
                DEFAULT_LIST_TYPE,
                None,
            )
        )
        assert calls[0] == ("https://example.com/index.txt", {})
        assert calls[1][1]["timeout"] == manager_module.DEFAULT_FETCH_TIMEOUT
        assert calls[1][1]["attempts"] == manager_module.DEFAULT_LISTED_URL_ATTEMPTS
        assert calls[1][1].get("client") is not None

    def test_url_source_honours_the_configured_timeout(
        self, tmp_path, monkeypatch
    ) -> None:
        sm = _manager(tmp_path)
        calls = self._record(sm, monkeypatch)

        result = asyncio.run(
            sm.fetch_source(
                {
                    "name": "direct",
                    "type": "url",
                    "url": "https://example.com/sub.txt",
                    "timeout": 7.5,
                    "attempts": 1,
                }
            )
        )
        assert result.ok is True
        assert calls == [
            ("https://example.com/sub.txt", {"timeout": 7.5, "attempts": 1}),
        ]

    def test_bad_override_values_fail_fast(self, tmp_path, monkeypatch) -> None:
        sm = _manager(tmp_path)
        calls = self._record(sm, monkeypatch)

        with pytest.raises(SourceConfigError, match=r"source\.(timeout|attempts)"):
            asyncio.run(
                sm.fetch_source(
                    {
                        "name": "direct",
                        "type": "url",
                        "url": "https://example.com/sub.txt",
                        "timeout": "soon",
                        "attempts": True,
                    }
                )
            )
        assert calls == []


class TestManualPinningForbidsConnectionReuse:
    """A manually pinned fetch must not ride another host's TLS session.

    ``_PinnedTarget`` rewrites the URL origin to the validated address, which is
    what httpcore keys its connection pool on. ``sni_hostname`` steers the
    handshake but is not part of that key, so without an explicit close the
    second of two hostnames sharing one address is answered over the first one's
    verified session — its certificate is never checked against its own name.
    ``PinnedAsyncTransport`` decides this in ``pinned_reuse_headers``; this is
    the manual path asking the same question and getting the same answer.
    """

    async def test_hostname_target_forbids_reuse(self, monkeypatch) -> None:
        async def resolve(host: str, **_kwargs) -> list[str]:
            return ["93.184.216.34"]

        monkeypatch.setattr("src.sources.manager.resolve_global_ips", resolve)
        pinned = await SourceManager._pin_public_target("https://a.example/f.txt")
        assert pinned.reuse_headers == {"Connection": "close"}
        assert pinned.extensions == {"sni_hostname": "a.example"}
        assert pinned.host_header == "a.example"

    async def test_ip_literal_target_keeps_the_pool(self, monkeypatch) -> None:
        async def resolve(_host: str, **_kwargs) -> list[str]:
            return ["93.184.216.34"]

        monkeypatch.setattr("src.sources.manager.resolve_global_ips", resolve)
        pinned = await SourceManager._pin_public_target("https://93.184.216.34/f.txt")
        assert pinned.reuse_headers == {}

    async def test_the_hop_sends_the_close_and_keeps_host_and_sni(
        self, monkeypatch
    ) -> None:
        seen: list[dict[str, object]] = []

        class _Response:
            status_code = 200
            headers: dict[str, str] = {}
            encoding = "utf-8"
            content = b"body"

            def raise_for_status(self) -> None:
                return None

            async def aiter_bytes(self, chunk_size: int = 0):
                yield self.content

        class _Stream:
            async def __aenter__(self) -> _Response:
                return _Response()

            async def __aexit__(self, *_exc: object) -> None:
                return None

        class _Client:
            def stream(self, _method, url, **kwargs):
                seen.append({"url": url, **kwargs})
                return _Stream()

        async def resolve(_host: str, **_kwargs) -> list[str]:
            return ["93.184.216.34"]

        monkeypatch.setattr("src.sources.manager.resolve_global_ips", resolve)
        location, body = await SourceManager._stream_hop(
            _Client(),  # type: ignore[arg-type]
            await SourceManager._pin_public_target("https://a.example/f.txt"),
            {"User-Agent": "probe"},
            logical_url="https://a.example/f.txt",
        )
        assert location is None
        assert body == "body"
        assert seen[0]["headers"] == {
            "User-Agent": "probe",
            "Connection": "close",
            "Host": "a.example",
        }
        assert seen[0]["extensions"] == {"sni_hostname": "a.example"}


class TestTransientResolverRetry:
    """``None`` from resolve_global_ips = transient failure: retried once.

    A dropped URL is final for the whole run, so one slow answer used to cost
    an entire upstream index. A ``[]`` verdict (resolved into private space)
    is terminal and must never retry.
    """

    async def test_none_then_public_succeeds(self, monkeypatch) -> None:
        sm = SourceManager()
        calls: list[str] = []

        async def flaky(host: str, **kwargs) -> list[str] | None:
            calls.append(host)
            return ["93.184.216.34"] if len(calls) > 1 else None

        monkeypatch.setattr(
            "src.sources.manager.resolve_global_ips",
            flaky,
        )
        url = "https://example.com/f.txt"
        pinned = await sm._pin_public_target(url)
        assert calls == ["example.com", "example.com"]
        assert pinned.connect_urls

    async def test_private_verdict_never_retries(self, monkeypatch) -> None:
        sm = SourceManager()
        calls: list[str] = []

        async def private(host: str, **kwargs) -> list[str] | None:
            calls.append(host)
            return []

        monkeypatch.setattr(
            "src.sources.manager.resolve_global_ips",
            private,
        )
        url = "https://internal.example/f.txt"
        with pytest.raises(ValueError, match="non-public"):
            await sm._pin_public_target(url)
        assert calls == ["internal.example"]


class TestStrictSourceValidation:
    def test_string_and_boolean_fields_fail_closed(self) -> None:
        with pytest.raises(SourceConfigError, match="expected string"):
            validate_source_definition({"name": 1}, require_runtime=False)
        with pytest.raises(SourceConfigError, match="must not be empty"):
            validate_source_definition({"name": " "}, require_runtime=False)
        with pytest.raises(SourceConfigError, match="expected boolean"):
            validate_source_definition({"enabled": "maybe"}, require_runtime=False)

    def test_url_and_list_type_fields_fail_closed(self) -> None:
        with pytest.raises(SourceConfigError, match="absolute HTTP/HTTPS"):
            validate_source_definition(
                {"url": "ftp://example.com/a.txt"}, require_runtime=False
            )
        with pytest.raises(SourceConfigError, match="invalid port"):
            validate_source_definition(
                {"url": "https://example.com:bad/a.txt"}, require_runtime=False
            )
        with pytest.raises(SourceConfigError, match="non-empty list_type"):
            validate_source_definition({"list_type": 1}, require_runtime=False)
        with pytest.raises(SourceConfigError, match="expected list"):
            validate_source_definition(
                {"include_files": "a.txt"}, require_runtime=False
            )

    def test_disabled_metadata_is_structurally_checked(self) -> None:
        with pytest.raises(SourceConfigError, match="expected mapping"):
            validate_source_definition({"disabled": []}, require_runtime=False)
        with pytest.raises(SourceConfigError, match="unknown disabled key"):
            validate_source_definition(
                {"disabled": {"unknown": True}}, require_runtime=False
            )
        with pytest.raises(SourceConfigError, match=r"disabled\.at"):
            validate_source_definition({"disabled": {"at": 1}}, require_runtime=False)
        with pytest.raises(SourceConfigError, match=r"disabled\.reason"):
            validate_source_definition(
                {"disabled": {"reason": " "}}, require_runtime=False
            )
        with pytest.raises(SourceConfigError, match=r"disabled\.auto"):
            validate_source_definition(
                {"disabled": {"auto": "sometimes"}}, require_runtime=False
            )

    def test_runtime_requirements_are_not_implicit(self) -> None:
        with pytest.raises(SourceConfigError, match="type.*required"):
            validate_source_definition({"name": "x"}, require_runtime=True)
        with pytest.raises(SourceConfigError, match="unknown source type"):
            validate_source_definition(
                {"name": "x", "type": "ftp"}, require_runtime=True
            )
        with pytest.raises(SourceConfigError, match=r"\.url.*required"):
            validate_source_definition(
                {"name": "x", "type": "url"}, require_runtime=True
            )
        with pytest.raises(SourceConfigError, match="absolute HTTP/HTTPS"):
            validate_source_definition(
                {"name": "x", "type": "subscription", "url": "ftp://example.com/a"},
                require_runtime=True,
            )
        with pytest.raises(SourceConfigError, match="owner.*required"):
            validate_source_definition(
                {"name": "x", "type": "raw", "repo": "r"}, require_runtime=True
            )
        with pytest.raises(SourceConfigError, match="path.*required for raw"):
            validate_source_definition(
                {"name": "x", "type": "raw", "owner": "o", "repo": "r"},
                require_runtime=True,
            )
        with pytest.raises(SourceConfigError, match="path.*required for subscription"):
            validate_source_definition(
                {"name": "x", "type": "subscription", "owner": "o", "repo": "r"},
                require_runtime=True,
            )

    def test_document_shape_and_duplicate_list_type_fail(self) -> None:
        with pytest.raises(SourceConfigError, match="root must be an object"):
            validate_sources_document([])
        with pytest.raises(SourceConfigError, match="unknown root field"):
            validate_sources_document({"sources": [], "extra": True})
        with pytest.raises(SourceConfigError, match="missing required root field"):
            validate_sources_document({})
        with pytest.raises(SourceConfigError, match="expected list"):
            validate_sources_document({"sources": {}})
        with pytest.raises(SourceConfigError, match="conflicting list_type"):
            validate_sources_document(
                {
                    "sources": [
                        {
                            "name": "x",
                            "type": "url",
                            "url": "https://example.com/a",
                            "list_type": "blacklist",
                            "group": "whitelist",
                        }
                    ]
                }
            )
        # Same value across keys is consistent, not a conflict.
        docs = validate_sources_document(
            {
                "sources": [
                    {
                        "name": "x",
                        "type": "url",
                        "url": "https://example.com/a",
                        "list_type": "blacklist",
                        "group": "BLACKLIST",
                    }
                ]
            }
        )
        assert docs[0]["name"] == "x"


class TestManagerConfigBoundaries:
    def test_directory_config_paths_are_rejected(self, tmp_path) -> None:
        settings = tmp_path / "settings.yaml"
        settings.write_text("sources:\n  max_concurrent_fetches: 1\n", encoding="utf-8")
        sources_dir = tmp_path / "sources.json"
        sources_dir.mkdir()
        with pytest.raises(ValueError, match="Sources path is not a file"):
            SourceManager(sources_file=sources_dir, settings_file=settings)

        sources = tmp_path / "valid-sources.json"
        sources.write_text('{"sources": []}', encoding="utf-8")
        settings_dir = tmp_path / "settings-dir"
        settings_dir.mkdir()
        with pytest.raises(ValueError, match="Settings path is not a file"):
            SourceManager(sources_file=sources, settings_file=settings_dir)

    def test_resolve_config_path_errors_are_wrapped(
        self, tmp_path, monkeypatch
    ) -> None:
        def broken_resolve(*args, **kwargs):
            raise OSError("path service failed")

        monkeypatch.setattr(manager_module, "resolve_project_path", broken_resolve)
        with pytest.raises(SourceConfigError, match="sources_file is invalid"):
            SourceManager(
                sources_file=str(tmp_path / "sources.json"),
                settings_file=str(tmp_path / "settings.yaml"),
            )

    def test_settings_sources_must_be_mapping(self, tmp_path) -> None:
        sm = _manager(tmp_path)
        sm.settings["sources"] = []
        with pytest.raises(
            SourceConfigError, match="settings.sources must be a mapping"
        ):
            sm._settings_sources()

    def test_invalid_concurrency_falls_back_to_ten(self, tmp_path, monkeypatch) -> None:
        monkeypatch.setattr(
            SourceManager,
            "_load_settings",
            lambda self: {"sources": {"max_concurrent_fetches": "bad"}},
        )
        monkeypatch.setattr(SourceManager, "_load_sources", lambda self: [])
        sm = SourceManager(
            sources_file=str(tmp_path / "sources.json"),
            settings_file=str(tmp_path / "settings.yaml"),
        )
        assert sm._semaphore._value == 10

    def test_global_budget_stops_raw_source_before_github_call(self, tmp_path) -> None:
        sm = _manager(tmp_path)
        sm._run_budget.files_used = sm._run_budget.max_files or 0
        result = asyncio.run(
            sm.fetch_source(
                {
                    "name": "raw",
                    "type": "raw",
                    "owner": "o",
                    "repo": "r",
                    "path": "dir",
                }
            )
        )
        assert result.ok is False
        assert "fetch budget" in (result.error or "")


class TestManagerFetchErrors:
    def test_url_list_index_budget_failure(self, tmp_path, monkeypatch) -> None:
        sm = SourceManager(
            sources_file=_empty_sources_file(tmp_path),
            settings_file=_budget_settings_file(tmp_path, max_bytes_per_source=1),
        )

        async def fake_direct(url, **kwargs):
            return "too-large-index"

        monkeypatch.setattr(sm, "_fetch_direct_url", fake_direct)
        result = asyncio.run(
            sm._fetch_url_list(
                {"name": "index", "url": "https://example.com/index.txt"},
                "index",
                DEFAULT_LIST_TYPE,
                None,
            )
        )
        assert result.ok is False
        assert "fetch budget" in (result.error or "")

    def test_url_list_exhaustion_after_index(self, tmp_path, monkeypatch) -> None:
        sm = SourceManager(
            sources_file=_empty_sources_file(tmp_path),
            settings_file=_budget_settings_file(tmp_path, max_bytes_per_source=4),
        )

        async def fake_direct(url, **kwargs):
            return "1234"

        monkeypatch.setattr(sm, "_fetch_direct_url", fake_direct)
        result = asyncio.run(
            sm._fetch_url_list(
                {"name": "index", "url": "https://example.com/index.txt"},
                "index",
                DEFAULT_LIST_TYPE,
                None,
            )
        )
        assert result.ok is False
        assert "fetch budget" in (result.error or "")

    def test_url_list_rejects_content_after_charge_failure(
        self, tmp_path, monkeypatch, caplog
    ) -> None:
        caplog.set_level("WARNING", logger="src.sources.manager")
        sm = SourceManager(
            sources_file=_empty_sources_file(tmp_path),
            settings_file=_budget_settings_file(tmp_path, max_bytes_per_source=20),
        )

        async def fake_direct(url, **kwargs):
            if str(url).endswith("index.txt"):
                return "https://a"
            return "x" * 20

        monkeypatch.setattr(sm, "_fetch_direct_url", fake_direct)
        result = asyncio.run(
            sm._fetch_url_list(
                {"name": "index", "url": "https://example.com/index.txt"},
                "index",
                DEFAULT_LIST_TYPE,
                None,
            )
        )
        assert result.ok is False
        assert "after the fetch budget" in caplog.text

    def test_shared_client_retries_transport_errors(
        self, tmp_path, monkeypatch
    ) -> None:
        sm = _manager(tmp_path)
        calls: list[str] = []

        async def fake_validated(client, url, headers):
            calls.append(url)
            if len(calls) == 1:
                raise httpx.ConnectError("temporary")
            return "recovered"

        async def fake_sleep(seconds):
            return None

        monkeypatch.setattr(
            SourceManager, "_get_validated", staticmethod(fake_validated)
        )
        monkeypatch.setattr(manager_module.asyncio, "sleep", fake_sleep)
        result = asyncio.run(
            sm._fetch_direct_url(
                "https://example.com/file.txt",
                attempts=2,
                client=mock.MagicMock(),
            )
        )
        assert result == "recovered"
        assert len(calls) == 2

    def test_url_list_source_validation_runs_before_fetch(self, tmp_path) -> None:
        sm = _manager(tmp_path)
        with pytest.raises(SourceConfigError, match="unknown field"):
            asyncio.run(
                sm.fetch_source(
                    {
                        "name": "bad",
                        "type": "url",
                        "url": "https://example.com/a",
                        "mystery": True,
                    }
                )
            )


class TestSourceBudgetBoundaries:
    def test_negative_limits_and_usage_are_rejected(self) -> None:
        with pytest.raises(ValueError, match="max_bytes"):
            SourceBudget(max_bytes=-1)
        with pytest.raises(ValueError, match="max_links"):
            SourceBudget(max_links=-1)
        with pytest.raises(ValueError, match="budget usage"):
            SourceBudget(bytes_used=-1)
        with pytest.raises(ValueError, match="budget usage"):
            SourceBudget(links_used=-1)
        with pytest.raises(ValueError, match="budget usage"):
            SourceBudget(files_used=-1)

    def test_charge_helpers_update_each_counter(self) -> None:
        budget = SourceBudget(max_bytes=3, max_links=2, max_files=2)
        assert budget.charge_bytes(1) is True
        assert budget.charge_links(1) is True
        assert budget.charge_files(1) is True
        assert budget.remaining_values == (2, 1, 1)
        assert budget.exhausted is False
        with pytest.raises(ValueError, match="charge must be non-negative"):
            budget.charge(byte_count=-1)

    def test_global_budget_boundary_is_atomic(self) -> None:
        run_budget = SourceBudget(max_bytes=4, max_links=1, max_files=1)
        source_budget = SourceBudget(
            max_bytes=10,
            max_links=10,
            max_files=10,
            global_budget=run_budget,
        )
        assert source_budget.charge(byte_count=4, link_count=1, file_count=1)
        assert source_budget.exhausted is True
        assert run_budget.bytes_used == 4
        assert source_budget.charge(byte_count=1, link_count=1, file_count=1) is False
        assert run_budget.links_used == 1
        assert run_budget.files_used == 1

    def test_exhaust_spends_only_the_source_budget(self) -> None:
        """A rejected charge must become a visible stop for this source.

        Nothing is charged when a charge does not fit, so the fetch loop had no
        way to notice. exhaust() records it — while leaving the shared run
        budget alone, because one source hitting its ceiling must never end the
        run for the sources fetched after it.
        """
        run_budget = SourceBudget(max_bytes=100, max_links=100, max_files=100)
        source_budget = SourceBudget(
            max_bytes=10,
            max_links=5,
            max_files=2,
            global_budget=run_budget,
        )
        assert source_budget.charge(byte_count=3, link_count=1) is True
        source_budget.exhaust()
        assert source_budget.exhausted is True
        assert source_budget.remaining_values == (0, 0, 0)
        assert source_budget.charge(byte_count=1) is False
        # The run budget is untouched, so the next source still has room.
        assert run_budget.remaining_values == (97, 99, 100)
        assert run_budget.exhausted is False

    def test_exhaust_leaves_unbounded_dimensions_alone(self) -> None:
        """An unlimited dimension must not be pinned to a made-up zero."""
        run_budget = SourceBudget(max_bytes=100)
        source_budget = SourceBudget(max_bytes=10, global_budget=run_budget)
        source_budget.exhaust()
        assert source_budget.exhausted is True
        assert source_budget.remaining_links is None
        assert source_budget.remaining_files is None
        assert run_budget.remaining_values == (100, None, None)


class TestDnsTimeoutEdges:
    @pytest.mark.parametrize("timeout", ["bad", math.nan, math.inf, 0, -1])
    async def test_invalid_timeout_returns_none_without_dns(self, timeout) -> None:
        assert (
            await net_module.resolve_host_addresses("example.test", timeout=timeout)
            is None
        )

    async def test_timeout_includes_slow_slot_acquisition(self, monkeypatch) -> None:
        class _SlowSlots:
            def __init__(self) -> None:
                self.released = 0

            def acquire(self) -> bool:
                time.sleep(0.03)
                return True

            def release(self) -> None:
                self.released += 1

        slots = _SlowSlots()
        monkeypatch.setattr(net_module, "_lookup_slots", slots)
        assert (
            await net_module.resolve_host_addresses("example.test", timeout=0.01)
            is None
        )
        assert slots.released == 1

    async def test_timeout_after_lookup_completion_is_none(self, monkeypatch) -> None:
        def completed_lookup(host: str) -> Future[list[tuple[object, ...]]]:
            future: Future[list[tuple[object, ...]]] = Future()
            future.set_result([(4, 1, 6, "", ("93.184.216.34", 0))])
            return future

        async def delayed_wrap(_future):
            await asyncio.sleep(0.03)
            return [(4, 1, 6, "", ("93.184.216.34", 0))]

        monkeypatch.setattr(net_module, "_start_lookup", completed_lookup)
        monkeypatch.setattr(net_module.asyncio, "wrap_future", delayed_wrap)
        assert (
            await net_module.resolve_host_addresses("example.test", timeout=0.01)
            is None
        )

    async def test_deadline_after_slot_acquisition_is_checked(
        self, monkeypatch
    ) -> None:
        class _Clock:
            def __init__(self) -> None:
                self.calls = 0

            def time(self) -> float:
                # 1: the deadline, 2: the check right after the slot is taken.
                self.calls += 1
                return {1: 0.0, 2: 1.5}.get(self.calls, 1.5)

        class _NoTimeout:
            async def __aenter__(self):
                return self

            async def __aexit__(self, *_args):
                return False

        class _RecordingSlots:
            def __init__(self) -> None:
                self.released = 0

            def acquire(self) -> bool:
                return True

            def release(self) -> None:
                self.released += 1

        slots = _RecordingSlots()
        clock = _Clock()
        monkeypatch.setattr(net_module, "_lookup_slots", slots)
        monkeypatch.setattr(net_module.asyncio, "get_running_loop", lambda: clock)
        monkeypatch.setattr(
            net_module.asyncio, "timeout", lambda _seconds: _NoTimeout()
        )
        # No resolver thread may be started: the deadline is already gone, and
        # the slot it took has to go back.
        monkeypatch.setattr(
            net_module,
            "_start_lookup",
            lambda _host: pytest.fail("deadline must be checked before DNS starts"),
        )
        assert (
            await net_module.resolve_host_addresses("example.test", timeout=1) is None
        )
        assert clock.calls >= 2
        assert slots.released == 1

    async def test_deadline_after_resolver_future_is_checked(self, monkeypatch) -> None:
        class _Clock:
            def __init__(self) -> None:
                self.calls = 0

            def time(self) -> float:
                # 1: the deadline, 2: the check after the slot, 3: the check
                # after the resolver answered.
                self.calls += 1
                return {1: 0.0, 2: 0.2, 3: 2.0}.get(self.calls, 2.0)

        class _NoTimeout:
            async def __aenter__(self):
                return self

            async def __aexit__(self, *_args):
                return False

        infos = [(4, 1, 6, "", ("93.184.216.34", 0))]

        def completed_lookup(_host: str) -> Future[list[tuple[object, ...]]]:
            future: Future[list[tuple[object, ...]]] = Future()
            future.set_result(infos)
            return future

        async def immediate_wrap(_future):
            return infos

        clock = _Clock()
        monkeypatch.setattr(net_module, "_start_lookup", completed_lookup)
        monkeypatch.setattr(net_module.asyncio, "get_running_loop", lambda: clock)
        monkeypatch.setattr(
            net_module.asyncio, "wrap_future", lambda _future: immediate_wrap(None)
        )
        monkeypatch.setattr(
            net_module.asyncio, "timeout", lambda _seconds: _NoTimeout()
        )
        assert (
            await net_module.resolve_host_addresses("example.test", timeout=1) is None
        )
        assert clock.calls >= 3


class TestAuditFixesManagerHardening:
    def test_same_list_type_across_keys_is_allowed(self, tmp_path) -> None:
        validated = validate_source_definition(
            {
                "name": "x",
                "type": "url",
                "url": "https://example.com/a.txt",
                "list_type": "blacklist",
                "group": "black",
            },
            require_runtime=False,
        )
        assert validated["name"] == "x"
        with pytest.raises(SourceConfigError, match="conflicting"):
            validate_source_definition(
                {
                    "name": "x",
                    "type": "url",
                    "url": "https://example.com/a.txt",
                    "list_type": "blacklist",
                    "group": "whitelist",
                },
                require_runtime=False,
            )

    def test_filename_fallback_is_sanitized(self, tmp_path, monkeypatch) -> None:
        sm = SourceManager(
            sources_file=_empty_sources_file(tmp_path),
            settings_file=_empty_settings_file(tmp_path),
        )

        async def fake_direct(url, **kw):
            return "data"

        monkeypatch.setattr(sm, "_fetch_direct_url", fake_direct)
        result = asyncio.run(
            sm.fetch_source(
                {
                    "name": "../../evil",
                    "type": "url",
                    "url": "https://example.com/",
                }
            )
        )
        assert result.ok is True
        filename = result.files[0][0]
        assert "/" not in filename
        assert "\\" not in filename
        assert ".." not in filename

    def test_branch_none_defaults_to_main(self, tmp_path, monkeypatch) -> None:
        sm = SourceManager(
            sources_file=_empty_sources_file(tmp_path),
            settings_file=_empty_settings_file(tmp_path),
        )
        seen: dict[str, object] = {}

        async def fake_file(owner, repo, path, branch="main", **kw):
            seen["branch"] = branch
            return "content"

        monkeypatch.setattr(sm._github, "fetch_file", fake_file)
        result = asyncio.run(
            sm.fetch_source(
                {
                    "name": "s",
                    "type": "subscription",
                    "owner": "o",
                    "repo": "r",
                    "path": "f.txt",
                    "branch": None,
                }
            )
        )
        assert result.ok is True
        assert seen["branch"] == "main"

    def test_pin_rejects_port_zero(self, tmp_path) -> None:
        sm = SourceManager(
            sources_file=_empty_sources_file(tmp_path),
            settings_file=_empty_settings_file(tmp_path),
        )
        with pytest.raises(ValueError, match="non-public"):
            asyncio.run(sm._pin_public_target("https://example.com:0/path"))

    def test_whitespace_location_is_not_success(self, tmp_path, monkeypatch) -> None:
        import httpx as httpx_mod

        sm = SourceManager(
            sources_file=_empty_sources_file(tmp_path),
            settings_file=_empty_settings_file(tmp_path),
        )

        class _FakeResp:
            status_code = 302
            headers = {"location": "   "}

            def raise_for_status(self) -> None:
                return None

        class _Ctx:
            async def __aenter__(self) -> _FakeResp:
                return _FakeResp()

            async def __aexit__(self, *exc: object) -> None:
                return None

        class _FakePinned:
            connect_urls = ("https://r.example/file.txt",)
            host_header = "r.example"
            extensions: dict[str, str] = {}
            reuse_headers: dict[str, str] = {}

        async def fake_pin(url):
            return _FakePinned()

        monkeypatch.setattr(SourceManager, "_pin_public_target", staticmethod(fake_pin))
        monkeypatch.setattr(httpx_mod.AsyncClient, "stream", lambda *a, **k: _Ctx())
        with pytest.raises(ValueError, match="without a Location"):
            asyncio.run(sm._fetch_direct_url("https://r.example/file.txt", attempts=1))

    def test_direct_url_coerces_bad_timeout_and_attempts(
        self, tmp_path, monkeypatch
    ) -> None:
        sm = SourceManager(
            sources_file=_empty_sources_file(tmp_path),
            settings_file=_empty_settings_file(tmp_path),
        )
        _patch_url_guard(monkeypatch)
        monkeypatch.setattr(
            "src.sources.manager.httpx.AsyncClient",
            _streaming_client(lambda url: _FakeResponse(text="ok")),
        )
        assert (
            asyncio.run(
                sm._fetch_direct_url(
                    "https://example.com/f.txt",
                    timeout=True,  # type: ignore[arg-type]
                    attempts=None,  # type: ignore[arg-type]
                )
            )
            == "ok"
        )

    def test_direct_url_coerces_an_unconvertible_timeout(
        self, tmp_path, monkeypatch
    ) -> None:
        """``float(10 ** 400)`` raises OverflowError, not ValueError.

        The conversion used to happen inside the ``isinstance`` guard, so the
        validation raised on the very value it exists to reject: a per-source
        ``timeout`` override (external config) aborted the fetch instead of
        falling back to the shared default.
        """
        sm = SourceManager(
            sources_file=_empty_sources_file(tmp_path),
            settings_file=_empty_settings_file(tmp_path),
        )
        _patch_url_guard(monkeypatch)
        monkeypatch.setattr(
            "src.sources.manager.httpx.AsyncClient",
            _streaming_client(lambda url: _FakeResponse(text="ok")),
        )
        assert (
            asyncio.run(
                sm._fetch_direct_url(
                    "https://example.com/f.txt",
                    timeout=10**400,  # type: ignore[arg-type]
                    attempts=1,
                )
            )
            == "ok"
        )
