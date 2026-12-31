"""Command-line and notification behavior at invalid input boundaries."""

import sys
from pathlib import Path
from unittest.mock import Mock

import pytest

from src import main, repo_info
from src.notify import html_limits, report, telegram


@pytest.mark.parametrize(
    ("mode", "output", "error"),
    [
        ("--run", "../out.txt", "--output"),
        ("--run", "artifacts", "must name a FILE"),
        ("--revalidate-published", "artifacts", "must name a FILE"),
    ],
)
def test_invalid_output_stops_before_pipeline(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    mode: str,
    output: str,
    error: str,
) -> None:
    (tmp_path / "artifacts").mkdir()
    work = tmp_path / "work"
    work.mkdir()
    monkeypatch.chdir(work)
    monkeypatch.setenv("VPNPARSER_PROJECT_ROOT", str(tmp_path))
    monkeypatch.setattr(sys, "argv", ["vpnparser", mode, "--output", output])
    monkeypatch.setattr(main, "load_dotenv_if_available", lambda: None)
    monkeypatch.setattr(main, "_setup_logging", lambda verbose: None)
    run = Mock(return_value=(3, True))
    monkeypatch.setattr(main, "_run_once", run)
    assert main.main() == main.EXIT_USAGE
    run.assert_not_called()
    assert error in caplog.text


@pytest.mark.parametrize(
    ("contents", "expected"),
    [
        ("[]", "fallback/project"),
        ("publisher: false", "fallback/project"),
        ("publisher: {owner: 'bad name', repo: demo}", "fallback/project"),
        ("publisher: {owner: ' /owner/ ', repo: demo}", "owner/demo"),
    ],
)
def test_notification_repository_from_settings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, contents: str, expected: str
) -> None:
    for name in ("GITHUB_OWNER", "GITHUB_REPO", "GITHUB_REPOSITORY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("VPNPARSER_PROJECT_ROOT", str(tmp_path))
    monkeypatch.setattr(repo_info, "_git_origin_slug", lambda: "fallback/project")
    config = tmp_path / "config"
    config.mkdir()
    (config / "settings.yaml").write_text(contents, encoding="utf-8-sig")
    assert repo_info.github_repo_slug() == expected


def test_invalid_branch_candidates_never_become_raw_links(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GITHUB_BRANCH", ".")
    monkeypatch.setenv("GITHUB_REF_NAME", "x" * 201)
    monkeypatch.setenv("GITHUB_REF", "refs/heads/..")
    assert repo_info.github_branch("release/next") == "release/next"
    assert repo_info.github_branch("../outside") == "main"


@pytest.mark.parametrize(
    ("remote", "slug"),
    [
        ("ssh://git@GitHub.com:22/team/project.git/", "team/project"),
        ("https://github.com/team?param=/project", None),
        ("https://git\nhub.com/team/project", None),
        ("https://[broken", None),
    ],
)
def test_remote_slug_uses_the_parsed_path(remote: str, slug: str | None) -> None:
    assert repo_info._slug_from_remote_url(remote) == slug


def test_telegram_http_opener_disables_redirects(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    build = Mock()
    monkeypatch.setattr(telegram.urllib.request, "build_opener", build)
    request = object()
    assert telegram._open_url(request, 3) is build.return_value.open.return_value
    build.assert_called_once_with(telegram._NoRedirectHandler)
    build.return_value.open.assert_called_once_with(request, timeout=3)
    assert telegram._NoRedirectHandler().redirect_request() is None


def test_unreadable_rate_limit_metadata_uses_default_delay() -> None:
    headers = Mock()
    headers.get.side_effect = ValueError("bad header")
    assert telegram._retry_after_header_seconds(headers) is None
    body = '{"parameters": {"retry_after": 1e999}}'
    assert html_limits._flood_wait_seconds(body) == html_limits._DEFAULT_FLOOD_WAIT


def test_long_emoji_message_reserves_space_for_closing_tags() -> None:
    text = "<b>" + "🚀" * 25_000 + "</b>"
    result = html_limits._truncate_html_safe(text, 4096)
    assert result.startswith("<b>🚀")
    assert result.endswith("...</b>")
    assert len(result.encode("utf-16-le")) // 2 <= 4096
    assert not html_limits._open_tags(result)


def test_telegram_singbox_uses_canonical_counts_for_legacy_summaries() -> None:
    summary = {
        "validation": {
            "singbox_enabled": True,
            "lists": {"whitelist": {"checked": 7, "alive": 3}},
        }
    }
    text = report._format_validation_section(summary)
    assert "<b>Whitelist sing-box</b>: проверено 7, реально рабочих 3" in text
    assert "нет кандидатов" not in text


def test_unreadable_telegram_settings_warn_and_use_defaults(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    for name in ("VPNPARSER_SETTINGS", "VPNPARSER_SETTINGS_PATH"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("VPNPARSER_PROJECT_ROOT", str(tmp_path))
    path = tmp_path / "malformed.yaml"
    path.write_text("telegram: [", encoding="utf-8")
    assert telegram._telegram_enabled(settings_path=str(path))
    assert "telegram stays enabled" in caplog.text
    assert telegram._alert_min_alive(settings_path=str(path)) == 10


def test_missing_summary_settings_do_not_mask_active_alert_threshold(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    invalid = tmp_path / "invalid.yaml"
    invalid.write_text("telegram: {alert_min_alive: .inf}", encoding="utf-8")
    active = tmp_path / "active.yaml"
    active.write_text("telegram: {alert_min_alive: 27}", encoding="utf-8")
    monkeypatch.setenv("VPNPARSER_SETTINGS", str(active))
    summary = {"settings_file": str(tmp_path / "removed.yaml")}
    assert telegram._alert_min_alive(summary, settings_path=str(invalid)) == 27


def test_published_notification_survives_nonfinite_count(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", "dummy")
    monkeypatch.setenv("TELEGRAM_CHAT_ID", "test")
    monkeypatch.setenv("GITHUB_REPOSITORY", "example/project")
    monkeypatch.setattr(
        telegram, "_load_run_summary", lambda _: {"telegram": {"enabled": True}}
    )
    monkeypatch.setattr(telegram, "_format_trend_alert", lambda _: "")
    monkeypatch.setattr(telegram, "_previous_published_lines", lambda _: set())
    send = Mock(return_value=True)
    monkeypatch.setattr(telegram, "_send_telegram", send)
    assert telegram.send_notification(
        configs_count=float("inf"),
        subscription_file=str(tmp_path / "missing.txt"),
        publish_state="published",
    )
    send.assert_called_once()
    message = send.call_args.args[2]
    assert "Подписка обновлена</b>" in message
    assert "данных по файлам нет" in message
