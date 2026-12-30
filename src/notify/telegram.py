"""Telegram notifier with rotating fun VPN facts.

Sends a message to a Telegram chat after each pipeline run with:
- Config count and countries, freshness timestamp, publish delta
- Subscription URLs (combined, blacklist, whitelist, dynamic mix)

Usage (standalone, from CLI):
    python -m src.notify.telegram --configs 50 --countries "DE FI NL US"

Usage (imported):
    from src.notify.telegram import send_notification
    send_notification(configs_count=50, countries="DE FI NL US")
"""

from __future__ import annotations

import argparse
import contextlib
import json
import logging
import os
import re
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import quote

import yaml

from src.notify import report as _report
from src.notify.html_limits import (  # noqa: F401  (re-exports: tests reach these via telegram_module)
    _ELLIPSIS,
    _MAX_ENTITY_LEN,
    _PAIRED_TAGS,
    _SELF_CLOSING_TAGS,
    _SEND_ATTEMPTS,
    _TELEGRAM_MAX_TEXT,
    _TOKEN_MIN_LEN,
    _URL_FORBIDDEN_CHARS,
    _flood_wait_seconds,
    _open_tags,
    _safe_cut_offset,
    _truncate_html_safe,
    _utf16_len,
)
from src.notify.report import (
    _format_country_codes,
    _format_country_counts,
    _format_delta_section,
    _format_publish_headline,
    _format_source_alerts,
    _format_trend_alert,
    _format_validation_section,
    _list_liveness_counts,
    _mix_label,
    _publish_state,
    _subscription_urls,
)
from src.parsers.base import split_host_port
from src.repo_info import github_branch, github_repo_slug
from src.utils.paths import project_root, resolve_safe_output_path, write_text_atomic

# Re-exports: tests reach these privates via `telegram_module.<name>`, and
# the patch surface (monkeypatch.setattr(telegram_module, ...)) must keep
# resolving here. Module-qualified binds keep ruff from pruning them as
# "unused imports" without self-assignment tricks.
_SUBSCRIPTION_LABELS = _report.SUBSCRIPTION_LABELS
_country_name = _report._country_name
_decode_subscription_lines = _report._decode_subscription_lines
_format_permanently_disabled_sources = _report._format_permanently_disabled_sources
_is_watermark_line = _report._is_watermark_line
_repo_relative_output = _report._repo_relative_output
_stats_history_path = _report._stats_history_path

logger = logging.getLogger(__name__)

# --- limits & truncation: src/notify/html_limits.py (re-exported below) ---


def _repo_slug() -> str:
    """Return owner/repo for Telegram URLs."""
    return github_repo_slug()


def _repo_branch() -> str:
    """Return branch for raw GitHub subscription URLs."""
    return github_branch()


# _h/_b/_link: single definitions live in report.py (imported below);
# this module and its tests use the same functions.
_h = _report._h


_b = _report._b


_link = _report._link


#: Handle credited in the bot intro. Overridable so a fork does not advertise
#: this deployment's author; the default keeps the current behaviour.
_DEFAULT_BOT_AUTHOR = "@dutysissy"


def _bot_author() -> str:
    """Return the handle credited in the intro line (env-overridable)."""
    return (os.environ.get("TELEGRAM_BOT_AUTHOR") or "").strip() or _DEFAULT_BOT_AUTHOR


def _bot_intro() -> str:
    repo_slug = _repo_slug()
    repo_url = f"https://github.com/{repo_slug}"
    return (
        f"🤖 {_b('Я — vpnparser бот')} от {_h(_bot_author())}\n"
        "📡 Парсю публичные VPN конфиги каждый час\n"
        f"🔗 {_link(repo_slug, repo_url)}"
    )


_FACT_HISTORY_FILE = "facts_history.json"
_FACT_HISTORY_MAX = 50  # keep last 50 facts

_FACT_FALLBACK_NO_KEY = (
    "VPN расшифровывается как Very Private Network "
    "(шутка, на самом деле Virtual Private Network)."
)

# Multiple fallback facts — rotate so consecutive messages don't repeat.
_FACT_FALLBACKS = [
    "Первый VPN был создан в 1996 году компанией Microsoft. С тех пор мы прячемся от провайдеров уже 30 лет.",  # noqa: E501
    "Слово VPN на латыни звучит бы как 'privatus iter', что примерно переводится как 'тайный путь'. Римляне бы оценили.",  # noqa: E501
    "Если бы VPN был человеком, он бы носил плащ, шляпу и говорил бы 'я не был здесь' каждому встречному.",  # noqa: E501
    "В некоторых странах за использование VPN можно получить штраф. В других — просто нормальный интернет.",  # noqa: E501
    "VPN не делает вас анонимным. Он делает вас 'труднодоступным'. Это как прятаться за ширмой — видно ноги, но не лицо.",  # noqa: E501
    "Самый популярный пароль для WiFi в 2024 году — '12345678'. VPN хотя бы пытается вас защитить.",  # noqa: E501
    "Без VPN ваш провайдер знает каждый сайт, который вы посещаете. С VPN — он знает только что вы зашли в туннель.",  # noqa: E501
    "VPN-протокол WireGuard состоит всего из 4000 строк кода. OpenVPN — из 70 000. Иногда меньше — значит лучше.",  # noqa: E501
    "Первый протокол VPN (PPTP) был создан Microsoft в 1996 году. Сейчас его не рекомендуют даже сами разработчики.",  # noqa: E501
    "Tor и VPN — это не одно и то же. Tor — это лук, VPN — это труба. Оба прячут, но по-разному.",  # noqa: E501
    "В Китае более 700 миллионов пользователей VPN. Это больше, чем население всей Европы.",  # noqa: E501
    "VPN-серверы в Швейцарии и Исландии популярны из-за строгих законов о приватности. Банки данных — не банки денег.",  # noqa: E501
    "Самый дорогой VPN стоит около $15 в месяц. Самый дешёвый — ваш сосед с OpenVPN на Raspberry Pi.",  # noqa: E501
    "Слово 'туннелирование' в VPN — это не метафора. Ваш трафик реально упаковывается в другой пакет, как матрёшка.",  # noqa: E501
    "Если вы используете бесплатный VPN, вы — товар. Ваш данные могут продаваться. К счастью, наш парсер находит бесплатные серверы, а не бесплатный VPN-сервис.",  # noqa: E501
]


#: Repo-relative paths used when the run summary does not name the outputs.


def _load_run_summary(filepath: str) -> dict[str, Any]:
    """Load output/run-summary.json written by the pipeline."""
    if not filepath:
        return {}
    try:
        with resolve_safe_output_path(filepath).open("r", encoding="utf-8") as f:
            data = json.load(f)
    except Exception:
        return {}
    return data if isinstance(data, dict) else {}


def _subscription_file_paths(subscription_file: str) -> dict[str, str]:
    """Return expected local output files using the combined path as anchor.

    Resolved like the runner writes them (project root for relative paths),
    so a different CWD does not point the fallback counts at stray files.
    """
    raw = subscription_file or "output/subscription.txt"
    candidate = Path(raw)
    if not candidate.is_absolute():
        with contextlib.suppress(ValueError):
            candidate = resolve_safe_output_path(raw)
    combined = candidate
    output_dir = combined.parent
    return {
        "combined": str(combined),
        "blacklist": str(output_dir / "subscription-blacklist.txt"),
        "whitelist": str(output_dir / "subscription-whitelist.txt"),
        "mix": str(output_dir / "subscription-mix.txt"),
    }


def _fallback_subscription_line(configs_count: int, countries: str) -> str:
    """Render the caller-supplied totals when no per-output data was found.

    ``send_notification`` receives the count the pipeline reported (the
    ``--configs`` CLI flag is required for exactly this case), so a missing
    run-summary.json plus unreadable output files must not leave the operator
    with a notification that contains no numbers at all.
    """
    if configs_count <= 0:
        return "  данных по файлам нет"
    country_text = _format_country_codes(countries)
    # The country list is the caller's allow-list, not a measurement — label it
    # so it never reads like the per-country counts of the lines above.
    suffix = f" — ожидались {country_text}" if country_text else ""
    return f"  {_b(_SUBSCRIPTION_LABELS['combined'])}: {configs_count}{suffix}"


def _format_subscriptions_section(
    summary: dict[str, Any],
    subscription_file: str,
    *,
    fallback_count: int = 0,
    fallback_countries: str = "",
) -> str:
    """Render the per-output subscription lines.

    Args:
        summary: Parsed run-summary.json (may be empty).
        subscription_file: Combined output path, used to locate sibling files.
        fallback_count: Config count reported by the caller, used only when
            neither the summary nor the local files yielded any number.
        fallback_countries: Country codes reported by the caller, same fallback.
    """
    outputs = summary.get("outputs")
    lines = [f"{_b('📍 Подписки и страны')}:"]

    if isinstance(outputs, dict) and outputs:
        for key in ("combined", "blacklist", "whitelist", "mix"):
            item = outputs.get(key)
            if not isinstance(item, dict):
                continue
            label = (
                _mix_label(summary)
                if key == "mix"
                else _SUBSCRIPTION_LABELS.get(key, key)
            )
            try:
                count = int(item.get("count") or 0)
            except (TypeError, ValueError, OverflowError):
                # OverflowError: a corrupted summary can hold `inf` (JSON
                # "1e999" parses to infinity), which int() refuses. Without it
                # the whole notification died and nothing was sent at all.
                count = 0
            countries = item.get("countries")
            country_text = _format_country_counts(
                countries if isinstance(countries, dict) else {},
            )
            lines.append(f"  {_b(label)}: {count} — {country_text}")
        location_outputs = [
            item
            for key, item in outputs.items()
            if str(key).startswith("location_") and isinstance(item, dict)
        ]
        if location_outputs:
            total_locations = len(location_outputs)
            try:
                max_count = max(
                    int(item.get("count") or 0) for item in location_outputs
                )
            except (TypeError, ValueError, OverflowError):
                max_count = 0
            lines.append(
                f"  {_b('Локации')}: {total_locations} файлов, до {max_count} серверов",
            )
        if len(lines) > 1:
            return "\n".join(lines)

    for key, filepath in _subscription_file_paths(subscription_file).items():
        counts = _count_countries_from_file(filepath)
        if not counts:
            continue
        label = _SUBSCRIPTION_LABELS.get(key, key)
        lines.append(
            f"  {_b(label)}: {sum(counts.values())} — {_format_country_counts(counts)}",
        )

    if len(lines) == 1:
        lines.append(_fallback_subscription_line(fallback_count, fallback_countries))
    return "\n".join(lines)


def _count_countries_from_file(filepath: str) -> dict[str, int]:
    """Decode subscription.txt and count configs per country.

    Returns a dict {country_code: count}, sorted by count descending.
    Returns empty dict if file can't be read or decoded.
    """
    from collections import Counter

    from src.validators.country_filter import detect_country

    try:
        with resolve_safe_output_path(filepath).open("r", encoding="utf-8") as f:
            raw = f.read().strip()
    except Exception:
        return {}

    try:
        import base64

        # validate=True: the default decoder silently drops non-alphabet
        # characters, so a plain-format file decoded into garbage instead of
        # failing and keeping its raw lines. A link-bearing text skips decode.
        # Whitespace is stripped first: files may arrive MIME-wrapped
        # (soft line breaks every 76 chars), which validate=True rejects.
        if "://" not in raw:
            text = base64.b64decode("".join(raw.split()), validate=True).decode("utf-8")
        else:
            text = raw
    except Exception:
        text = raw

    lines = [line.strip() for line in text.strip().split("\n") if "://" in line]

    countries: Counter[str] = Counter()
    for line in lines:
        # Skip watermark — structural detection (decoded ``add``), same as
        # everywhere else; the old substring check could never match because
        # base64 cannot contain dots.
        from src.aggregator.output import is_watermark_vmess

        if is_watermark_vmess(line):
            continue
        # Extract remark from fragment
        remark = ""
        if "#" in line:
            from urllib.parse import unquote

            remark = unquote(line.split("#", 1)[1].strip())
        # Extract host from link body. split_host_port handles bracketed
        # IPv6 (a plain .split(":") turned "2001:db8::1" into "2001").
        host = ""
        body = line.split("://", 1)[1] if "://" in line else ""
        if "@" in body:
            after_at = body.rsplit("@", 1)[1].split("?")[0].split("/", 1)[0]
            parsed_hp = split_host_port(after_at)
            if parsed_hp is not None:
                host = parsed_hp[0]
        # Use detect_country from country_filter (same logic as pipeline)
        code = detect_country(remark, host)
        if code:
            countries[code] += 1

    return dict(countries.most_common())


def _load_facts_history() -> list[str]:
    """Load previously generated facts from cache file.

    The file is written by :func:`_save_fact`, but it is also a tracked
    repository artifact, so it can hold anything a hand edit (or an older
    format) left there.  Only a list of *strings* is usable: the rotation
    calls ``.lower()`` on every entry, so a stray number or object used to
    abort the whole notification with an ``AttributeError`` several frames
    away from the actual cause.  Such a file is treated as empty.
    """
    try:
        with resolve_safe_output_path(_FACT_HISTORY_FILE).open(
            "r",
            encoding="utf-8",
        ) as f:
            data = json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return []
    except Exception:
        return []
    if not isinstance(data, list):
        return []
    return [entry for entry in data if isinstance(entry, str)]


def _save_fact(fact: str) -> None:
    """Append fact to history file, keeping last _FACT_HISTORY_MAX entries.

    No FileLock: the notifier is a single-writer step and the write itself
    is atomic (tmp file + os.replace), so a crash cannot tear the file —
    only a lost-update race between two concurrent notifiers remains. Retry
    once on failure to ride out that race.
    """
    for _ in range(2):
        try:
            history = _load_facts_history()
            history.append(fact)
            history = history[-_FACT_HISTORY_MAX:]
            # Atomic like every other state file: a crash mid-write used to be
            # able to truncate the only non-atomic state artifact, silently
            # resetting the rotation.
            write_text_atomic(
                resolve_safe_output_path(_FACT_HISTORY_FILE),
                json.dumps(history, ensure_ascii=False, indent=2),
            )
            return
        except Exception as exc:
            logger.warning("Could not save fact history: %s", exc)
    return


def _generate_fun_fact(*, save: bool = True) -> str:
    """Pick a fun VPN fact, rotating so consecutive messages don't repeat.

    The LLM-generated facts were removed: the only configured key was a
    Yandex one that every supported provider rejects with 401, so every call
    wasted seconds before falling back anyway. History-based rotation of the
    static fallbacks keeps the same variety for free.

    Args:
        save: Record the pick immediately (legacy default, keeps existing
            callers/tests green). The pipeline passes ``save=False`` and
            records only after a successful send, so a failed send does not
            burn a fact the subscribers never saw.
    """
    import random

    history = _load_facts_history()
    all_facts = [_FACT_FALLBACK_NO_KEY, *_FACT_FALLBACKS]
    seen = {h.lower().strip() for h in history}
    available = [f for f in all_facts if f.lower().strip() not in seen]
    if not available:
        # Everything has been shown once — restart the rotation.
        available = all_facts
    fact = random.choice(available)
    if save:
        _save_fact(fact)
    return fact


def _redact_token(text: str, token: str) -> str:
    """Mask the bot token (raw and percent-encoded) in *text*."""
    if not text or not token:
        return text
    masked = text.replace(token, "<redacted>")
    encoded = quote(token, safe="")
    if encoded != token:
        masked = masked.replace(encoded, "<redacted>")
    return masked


def _retry_after_header_seconds(headers: Any) -> float | None:
    """Read a numeric ``Retry-After`` (delta-seconds) from a response."""
    if headers is None:
        return None
    try:
        raw = headers.get("Retry-After")
    except Exception:
        return None
    if raw is None:
        return None
    try:
        seconds = float(str(raw).strip())
    except (TypeError, ValueError):
        return None
    return seconds if 0.0 <= seconds <= 300.0 else None


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse redirects instead of following them to an arbitrary host.

    The send URL embeds the bot token, so a followed 3xx would hand the token
    to whatever host the response names. Refusing turns it into an HTTPError
    the caller already handles.
    """

    def redirect_request(self, *args: object, **kwargs: object) -> None:
        return None


def _open_url(req: Any, timeout: float) -> Any:
    """Open *req* with redirects disabled.

    Module-level indirection so the send path has a single patchable seam
    (tests patch ``_open_url``); ``urllib.request.urlopen`` cannot be used
    directly because its global opener always follows redirects.
    """
    return urllib.request.build_opener(_NoRedirectHandler).open(req, timeout=timeout)


def _telegram_enabled(
    summary: dict[str, Any] | None = None,
    settings_path: str | None = None,
) -> bool:
    """Whether ``telegram.enabled`` allows sending. Absent key means enabled.

    Read from the run summary (the runner copies the ``telegram`` section
    there), then from the settings file, so it works both for a pipeline run
    and for a standalone ``--notify`` invocation. Only an explicit ``False``
    disables notifications.

    Args:
        summary: Parsed run summary, when there is one.
        settings_path: The ``--settings`` file the run used. Without it the
            project's default file was read even when the operator pointed the
            run somewhere else, so the on/off switch came from a different
            configuration than the pipeline.
    """
    if isinstance(summary, dict):
        section = summary.get("telegram")
        if isinstance(section, dict) and section.get("enabled") is not None:
            return bool(section["enabled"])
    # Anchored at the PROJECT ROOT, not the CWD. A CWD-relative open() made
    # `telegram.enabled: false` silently ineffective whenever the notifier ran
    # from a subdirectory — while its sibling _alert_min_alive resolved the
    # same file correctly, so the two disagreed.
    for candidate in _settings_path_candidates(settings_path):
        try:
            with open(candidate, encoding="utf-8-sig") as fh:
                loaded = yaml.safe_load(fh)
        except OSError:
            continue
        except Exception:
            logger.warning(
                "settings at %s are unreadable; telegram stays enabled",
                candidate,
            )
            return True
        section = loaded.get("telegram") if isinstance(loaded, dict) else None
        if isinstance(section, dict) and section.get("enabled") is not None:
            return bool(section["enabled"])
        return True
    return True


def _settings_path_candidates(settings_path: str | None = None) -> list[str]:
    """Settings paths to try, most specific first.

    An explicit ``--settings`` file wins over everything: it is the file the
    run itself used, so it is the only one whose ``telegram`` section describes
    this run.
    """
    candidates: list[str] = []
    if settings_path:
        candidates.append(str(settings_path))
    env_value = os.environ.get("VPNPARSER_SETTINGS")
    if env_value:
        candidates.append(env_value)
    try:
        root = Path(project_root())
    except Exception:  # pragma: no cover - defensive
        return candidates
    candidates.append(str(root / "config" / "settings.yaml"))
    return candidates


#: Upper bound for the configured alive floor. A corrupted value (an int of
#: 10**400, which int() converts happily) turned the threshold astronomical,
#: so every list with any checked config produced a false "alive collapsed"
#: alert. No subscription has this many servers.
_MAX_ALERT_FLOOR = 1_000_000


def _bounded_alert_floor(value: Any) -> int:
    """The configured floor as a sane non-negative int."""
    return min(max(0, int(value)), _MAX_ALERT_FLOOR)


def _alert_min_alive(
    summary: dict[str, Any] | None = None,
    settings_path: str | None = None,
) -> int:
    """Return the active Telegram floor from summary or settings."""
    data = summary if isinstance(summary, dict) else {}
    telegram = data.get("telegram")
    if not isinstance(telegram, dict):
        telegram = data.get("telegram_settings")
    if not isinstance(telegram, dict):
        settings_data = data.get("settings")
        if isinstance(settings_data, dict):
            telegram = settings_data.get("telegram")
    if not isinstance(telegram, dict) and data.get("alert_min_alive") is not None:
        telegram = {"alert_min_alive": data.get("alert_min_alive")}
    if isinstance(telegram, dict) and telegram.get("alert_min_alive") is not None:
        try:
            return _bounded_alert_floor(telegram["alert_min_alive"])
        except (TypeError, ValueError, OverflowError):
            # ``int(float("inf"))`` raises OverflowError (a JSON "1e999" in a
            # summary decodes to inf); uncaught it aborted the whole notify
            # step, so no message was sent at all.
            pass
    candidates: list[str] = []
    if settings_path:
        candidates.append(settings_path)
    active_file = data.get("settings_file")
    if isinstance(active_file, str) and active_file:
        candidates.append(active_file)
    for key in ("VPNPARSER_SETTINGS", "VPNPARSER_SETTINGS_PATH"):
        value = os.environ.get(key)
        if value:
            candidates.append(value)
    candidates.append("config/settings.yaml")
    try:
        import yaml

        for candidate in candidates:
            path = Path(candidate)
            if not path.is_absolute():
                path = resolve_safe_output_path(".", strict=True) / path
            with path.open("r", encoding="utf-8") as fh:
                loaded = yaml.safe_load(fh) or {}
            section = loaded.get("telegram") if isinstance(loaded, dict) else None
            if isinstance(section, dict) and section.get("alert_min_alive") is not None:
                try:
                    return _bounded_alert_floor(section["alert_min_alive"])
                except (TypeError, ValueError, OverflowError):
                    continue
    except Exception:
        logger.debug("active settings unreadable; using default alert floor")
    return 10


def _format_low_alive_alert(
    summary: dict[str, Any],
    settings_path: str | None = None,
) -> str:
    """One warning line per list whose verified-alive count collapsed."""
    # ``degraded_reasons`` is written by the runner even when the validation
    # block never got filled (a skipped fast-track revalidation, for instance),
    # so the banner must not sit behind a guard on ``validation.lists``: the
    # exact runs that most need the warning were the ones that returned early.
    validation = summary.get("validation")
    validation_map = validation if isinstance(validation, dict) else {}
    lists = validation_map.get("lists")
    lists_map = lists if isinstance(lists, dict) else {}
    alerts: list[str] = []
    # Infra-collapse banner: the runner computed explicit degradation reasons
    # (a full Xray sweep with zero survivors is a dead-proxy spiral, not 100%
    # dead input) — say so loudly before the per-list thresholds below.
    reasons = summary.get("degraded_reasons")
    if isinstance(reasons, list) and reasons:
        alerts.append(
            "🚨 Деградация пробы: "
            + "; ".join(_h(str(reason)) for reason in reasons)
            + " — похоже, умер пул прокси, а не все конфиги разом"
        )
    min_alive = _alert_min_alive(summary, settings_path)
    if min_alive <= 0:
        return "\n".join(alerts)
    validation_status = str(validation_map.get("status") or "").lower()
    if validation_status not in {"disabled", "validation_disabled"}:
        for key in ("blacklist", "whitelist"):
            item = lists_map.get(key)
            if not isinstance(item, dict):
                continue
            alive, checked = _list_liveness_counts(
                item,
                tcp_enabled=bool(validation_map.get("tcp_enabled")),
                tls_enabled=bool(validation_map.get("tls_enabled")),
                xray_enabled=bool(validation_map.get("xray_enabled")),
                singbox_enabled=bool(validation_map.get("singbox_enabled")),
            )
            if checked > 0 and alive < min_alive:
                alerts.append(
                    f"⚠️ {_b(key)}: живых {_b(alive)}/{_h(checked)} "
                    f"(порог {_h(min_alive)}) — проверьте пул прокси и источники"
                )
    return "\n".join(alerts)


def _current_subscription_lines(subscription_file: str) -> set[str]:
    try:
        with resolve_safe_output_path(subscription_file).open(
            "r",
            encoding="utf-8",
        ) as f:
            return _decode_subscription_lines(f.read())
    except Exception:
        return set()


def _previous_published_lines(subscription_file: str) -> set[str]:
    """Decode the previously published combined subscription.

    Baseline is the pre-run commit checked out by CI (``GITHUB_SHA``):
    publishing rewrites the working copy and pushes new commits *before* the
    notify step runs, so only git history still holds what subscribers see
    right now. Empty set when the baseline is unavailable — the delta line
    is then simply omitted instead of lying about "everything is new".

    Runs ``git show`` via blocking subprocess: the caller (send_notification
    via main._notify) is fully synchronous, so no ``to_thread`` offload is
    needed here — do not call this from the async pipeline without one.
    """
    sha = (os.environ.get("GITHUB_SHA") or "").strip()
    if not re.fullmatch(r"[0-9a-fA-F]{6,40}", sha or ""):
        logger.warning(
            "No GITHUB_SHA for the publish delta — omitting the delta line "
            "instead of reporting every config as new."
        )
        return set()
    path = (
        PurePosixPath(
            str(subscription_file or "output/subscription.txt").replace("\\", "/")
        )
        .as_posix()
        .lstrip("/")
    )
    try:
        result = subprocess.run(
            ["git", "show", f"{sha}:{path}"],
            capture_output=True,
            text=True,
            # git show emits raw subscription bytes; text=True alone decodes
            # with the ANSI code page (cp1251 on Windows), mangling non-ASCII
            # remarks so the diff-vs-published set never matched.
            encoding="utf-8",
            timeout=15,
            check=True,
        )
    except Exception as exc:
        # An empty baseline is indistinguishable from "everything is new" at
        # the call site, so the delta line is simply omitted — but a silent
        # swallow also hid a broken git (missing binary, shallow clone, the
        # file not existing at that SHA) from the operator who would have to
        # debug it. Report the failure; never the repository content.
        logger.warning(
            "Could not read %s at %s via git show (%s: %s) — "
            "omitting the publish delta.",
            path,
            sha,
            type(exc).__name__,
            str(exc)[:200],
        )
        return set()
    return _decode_subscription_lines(result.stdout)


def _send_telegram(token: str, chat_id: str, text: str) -> bool:
    """Send a message to Telegram via Bot API.

    A flood limit (HTTP 429) is retried once after the ``retry_after`` delay
    Telegram sends with it; 5xx and transport errors (URLError) get one retry
    with backoff (``_SEND_ATTEMPTS`` total attempts) — Telegram flakes with
    502s often enough that giving up immediately lost notifications. Other
    4xx give up immediately, and so does a connection the peer already
    dropped (reset/aborted/broken pipe): retrying a socket the remote closed
    cannot succeed and only delays the failure.

    Returns True on success, False on failure.
    """
    # Fail fast on empty credentials — otherwise we make a guaranteed-to-fail
    # network request that blocks for the full timeout (10s) before returning
    # False.  A negative ``chat_id`` is legitimate (Telegram groups/supergroups),
    # so only emptiness is rejected here.
    if not token or not str(token).strip() or not chat_id or not str(chat_id).strip():
        logger.warning("Telegram send skipped — empty token or chat_id")
        return False

    token = str(token).strip()
    chat_id = str(chat_id).strip()
    text = text or ""

    # Telegram sendMessage rejects text longer than 4096 UTF-16 units with a
    # 400.  Truncate defensively; avoid cutting inside an HTML tag which would
    # break parse_mode="HTML" and produce a 400.  The ellipsis and the closing
    # tags are counted inside the limit, so the result always fits.
    if _utf16_len(text) > _TELEGRAM_MAX_TEXT:
        text = _truncate_html_safe(text, _TELEGRAM_MAX_TEXT)
        logger.warning(
            "Telegram message truncated to %d UTF-16 units",
            _TELEGRAM_MAX_TEXT,
        )

    # Validate token format — fail fast instead of a 10s network timeout.
    # Telegram bot tokens: 123456789:ABC-DEF1234ghIkl-zyx57W2v1u123ew11
    if (
        ":" not in token
        or len(token) < _TOKEN_MIN_LEN
        or not token.split(":", 1)[0].isdigit()
        or not _URL_FORBIDDEN_CHARS.isdisjoint(token)
    ):
        logger.warning("Telegram token has invalid format — expected '<digits>:<hash>'")
        return False

    data = json.dumps(
        {
            "chat_id": chat_id,
            "text": text,
            "parse_mode": "HTML",
        },
    ).encode("utf-8")

    for attempt in range(1, _SEND_ATTEMPTS + 1):
        try:
            req = urllib.request.Request(
                f"https://api.telegram.org/bot{quote(token, safe='')}/sendMessage",
                data=data,
                headers={
                    "Content-Type": "application/json",
                    "User-Agent": "vpnparser/1.0",
                },
                method="POST",
            )

            # No redirect handler installed on purpose: urlopen's default
            # follows 301/302/303 to ANY host, so a 3xx (or an intercepting
            # proxy) could steer the request — with the bot token in the URL —
            # at an arbitrary endpoint, and a crafted body containing
            # {"ok": true} would count as a delivered notification.
            with _open_url(req, timeout=10) as resp:
                result = json.loads(resp.read().decode("utf-8"))
                return bool(result.get("ok", False))
        except urllib.error.HTTPError as exc:
            # HTTPError is file-like — read Telegram's error description. The
            # body is redacted before it reaches the log: it echoes the request
            # URL, and that URL carries the bot token.
            try:
                body = exc.read().decode("utf-8", errors="replace")
            except Exception:
                body = ""
            logger.warning(
                "Telegram API returned HTTP %d: %s",
                exc.code,
                _redact_token(body[:200], token),
            )
            if exc.code == 429 and attempt < _SEND_ATTEMPTS:
                # The header is authoritative when present; the JSON body's
                # retry_after was the only source consulted, so a header-only
                # 429 fell back to a 3s wait and burned every attempt.
                wait = _retry_after_header_seconds(exc.headers) or _flood_wait_seconds(
                    body
                )
                logger.warning(
                    "Telegram flood limit — retrying once in %.0fs.",
                    wait,
                )
                time.sleep(wait)
                continue
            if 500 <= exc.code < 600 and attempt < _SEND_ATTEMPTS:
                wait = 2.0 * attempt
                logger.warning(
                    "Telegram 5xx — retrying in %.0fs (attempt %d/%d).",
                    wait,
                    attempt + 1,
                    _SEND_ATTEMPTS,
                )
                time.sleep(wait)
                continue
            return False
        except urllib.error.URLError as exc:
            # URLError wraps everything from "could not connect" to "the peer
            # reset the connection after the body was on the wire". Only the
            # former is safe to retry: sendMessage has no idempotency key, so
            # retrying a reset-after-delivery posts the same message twice.
            # This is the same rule the read-phase timeout below already
            # follows.
            if isinstance(exc.reason, (socket.timeout, TimeoutError)):
                logger.warning(
                    "Telegram send read-timed out — not retrying "
                    "(the message may have been delivered)"
                )
                return False
            elif isinstance(
                exc.reason,
                (ConnectionResetError, ConnectionAbortedError, BrokenPipeError),
            ):
                logger.warning(
                    "Telegram send connection dropped mid-request — not retrying "
                    "(the message may have been delivered): %s",
                    _redact_token(str(exc.reason), token),
                )
                return False
            else:
                # exc.reason can quote the request URL, token included.
                logger.warning(
                    "Telegram send network error: %s",
                    _redact_token(str(exc.reason), token),
                )
            if attempt < _SEND_ATTEMPTS:
                wait = 2.0 * attempt
                logger.warning(
                    "Retrying Telegram send in %.0fs (attempt %d/%d).",
                    wait,
                    attempt + 1,
                    _SEND_ATTEMPTS,
                )
                time.sleep(wait)
                continue
            return False
        except TimeoutError as exc:
            # A READ-phase timeout (connect succeeded, response never came):
            # the request may still have been delivered, so retrying could
            # double-send — fail the attempt without a retry. The message goes
            # through the same redaction as every other branch: it is the last
            # place in _send_telegram that formatted an exception by hand.
            logger.warning(
                "Telegram send read-timed out — not retrying (the message "
                "may have been delivered): %s",
                _redact_token(str(exc), token),
            )
            return False
        except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError) as exc:
            # The same drop as the URLError branch above, arriving bare: urllib
            # wraps only ``h.request`` in URLError, so a reset during
            # ``getresponse()`` (http.client.RemoteDisconnected IS a
            # ConnectionResetError) reached the generic handler and was
            # reported as an unexplained failure.
            logger.warning(
                "Telegram send connection dropped while reading the response — "
                "not retrying (the message may have been delivered): %s",
                _redact_token(str(exc), token),
            )
            return False
        except Exception as exc:
            # Unexpected errors from urllib quote the request URL, which carries
            # the bot token in BOTH raw and percent-encoded form.
            logger.warning(
                "Telegram send failed unexpectedly: %s",
                _redact_token(str(exc), token),
            )
            return False
    return False  # pragma: no cover - the last attempt always returns above


def send_notification(
    configs_count: int,
    countries: str = "DE FI NL US GB FR JP SG CA",
    subscription_file: str = "",
    status_file: str = "",
    *,
    publish_state: str | None = None,
    settings_path: str | None = None,
) -> bool:
    """Return whether the Telegram notification was sent."""
    return (
        _send_notification(
            configs_count=configs_count,
            countries=countries,
            subscription_file=subscription_file,
            status_file=status_file,
            publish_state=publish_state,
            settings_path=settings_path,
        )
        is True
    )


def _send_notification(
    configs_count: int,
    countries: str,
    subscription_file: str,
    status_file: str,
    *,
    publish_state: str | None,
    settings_path: str | None,
    github_verification_failed: bool = False,
) -> bool | None:
    """Return True on delivery, False on failure and None on a configured skip."""
    token = (os.environ.get("TELEGRAM_BOT_TOKEN") or "").strip()
    chat_id = (os.environ.get("TELEGRAM_CHAT_ID") or "").strip()

    if not token or not chat_id:
        logger.info("Telegram credentials not set — skipping notification")
        return None

    summary = _load_run_summary(status_file)
    # The runner does not know its own summary path inside the payload; the
    # helper needs it only to locate sibling artifacts (health history).
    if isinstance(summary, dict) and status_file:
        summary["_status_file"] = status_file

    # `telegram.enabled` is a schema-valid setting, but the send path used to
    # gate on the credentials alone: an operator who wrote
    # `telegram: {enabled: false}` still got every notification. The setting
    # now actually disables sending, and stays absent-by-default (no key = send,
    # preserving the credential-driven behaviour).
    if not _telegram_enabled(summary, settings_path):
        logger.info("telegram.enabled is false in settings — skipping notification")
        return None

    # Normalise inputs.
    if not isinstance(configs_count, int):
        try:
            configs_count = int(configs_count)
        except (TypeError, ValueError):
            configs_count = 0
    configs_count = max(configs_count, 0)

    # Generate fun fact without recording yet — saved only after a
    # successful send (see below), so failures don't burn the rotation.
    # Tolerate legacy zero-arg test doubles.
    try:
        fact = _generate_fun_fact(save=False)
    except TypeError:
        fact = _generate_fun_fact()
    urls = _subscription_urls(
        summary,
        repo_slug=_repo_slug(),
        repo_branch=_repo_branch(),
    )

    validation_section = _format_validation_section(summary)
    low_alive_alert = _format_low_alive_alert(summary, settings_path)
    if low_alive_alert:
        validation_section = f"{validation_section}\n{low_alive_alert}"
    trend_alert = _format_trend_alert(status_file)
    if trend_alert:
        validation_section = f"{validation_section}\n{trend_alert}"
    source_alerts = _format_source_alerts(summary)
    if source_alerts:
        validation_section = f"{validation_section}\n{source_alerts}"
    subscriptions_section = _format_subscriptions_section(
        summary,
        subscription_file,
        fallback_count=configs_count,
        fallback_countries=countries,
    )

    state = _publish_state(summary, publish_state)
    headline = _format_publish_headline(state)
    publish = summary.get("publish")
    if state == "failed" and isinstance(publish, dict) and publish.get("published"):
        headline = "Публикация завершилась с ошибкой, часть файлов уже опубликована"
    message_headline = _b(headline)
    if github_verification_failed:
        message_headline = (
            f"{_b('⚠️ Не удалось подтвердить результат на GitHub')}\n"
            f"Результат пайплайна: {message_headline}"
        )
    elif state == "published":
        message_headline += ", обновите конфигурацию."
    repo_slug = _repo_slug()
    repo_url = f"https://github.com/{repo_slug}"
    # The message is sent seconds after publish, so send time == data
    # freshness; subscribers decide by the clock whether to re-import.
    updated_at = datetime.now(UTC).strftime("%d.%m %H:%M UTC")
    mix_label = _mix_label(summary)
    delta_section = (
        ""
        if github_verification_failed
        else _format_delta_section(
            _current_subscription_lines(subscription_file),
            _previous_published_lines(subscription_file),
        )
    )
    delta_line = f"{delta_section}\n" if delta_section else ""
    timestamp_label = (
        "Обновлено"
        if state == "published" and not github_verification_failed
        else "Время отчёта"
    )
    # The subscription links are the single actionable block of this message
    # and truncation cuts from the tail — so the fun fact goes LAST, after
    # the links. The previous order (fact then links) made an over-limit
    # message lose exactly the links while keeping the trivia.
    message = (
        f"{_bot_intro()}\n"
        f"\n"
        f"{message_headline}\n"
        f"🕒 {_b(timestamp_label)}: {_h(updated_at)}\n"
        f"{delta_line}"
        f"{validation_section}\n"
        f"\n"
        f"{subscriptions_section}\n"
        f"\n"
        f"{_b('📋 Подписки')} ({_link(repo_slug, repo_url)}):\n"
        f"  🔗 {_link('Общая', urls['combined'])}\n"
        f"  ⚫ {_link('Рабочий blacklist', urls['blacklist'])}\n"
        f"  ⚪ {_link('Рабочий whitelist', urls['whitelist'])}\n"
        f"  🧩 {_link(mix_label, urls['mix'])}\n"
        f"\n"
        f"{_b('🔮 Факт')}: {_h(fact)}\n"
    )

    ok = _send_telegram(token, chat_id, message)
    if ok:
        # Record the fact only when subscribers actually saw it — saving
        # before the send burned one rotation entry per failed send.
        _save_fact(fact)
    return ok


def send_crash_notification(
    error_message: str = "",
    *,
    settings_path: str | None = None,
) -> bool:
    """Send a compact pipeline-crash alert.

    :func:`send_notification` reports a *finished* run; a crashed pipeline
    produces no summary to report, and in ``--continuous`` mode that made
    every crash invisible in the chat — the loop just logged and retried.
    Returns True if sent, False if skipped or failed.

    ``telegram.enabled: false`` is honoured here too. It only gated the
    regular report, so an operator who turned notifications off still got
    crash alerts — the same setting meaning two different things on two send
    paths.
    """
    token = (os.environ.get("TELEGRAM_BOT_TOKEN") or "").strip()
    chat_id = (os.environ.get("TELEGRAM_CHAT_ID") or "").strip()
    if not token or not chat_id:
        logger.info("Telegram credentials not set — skipping crash notification")
        return False
    if not _telegram_enabled(None, settings_path):
        logger.info(
            "telegram.enabled is false in settings — skipping crash notification"
        )
        return False

    repo_slug = _repo_slug()
    updated_at = datetime.now(UTC).strftime("%d.%m %H:%M UTC")
    message = f"💥 {_b('Пайплайн упал')} ({_h(repo_slug)})\n🕒 {_h(updated_at)}\n"
    detail = (error_message or "").strip()
    if detail:
        message += f"\n{_h(detail[:300])}\n"
    return _send_telegram(token, chat_id, message)


def main() -> int:
    """CLI entry point."""
    parser = argparse.ArgumentParser(description="Send Telegram notification")
    parser.add_argument("--configs", type=int, required=True, help="Number of configs")
    parser.add_argument("--countries", type=str, default="DE FI NL US GB FR JP SG CA")
    parser.add_argument(
        "--file",
        type=str,
        default="output/subscription.txt",
        help="Path to subscription.txt for per-country breakdown",
    )
    parser.add_argument(
        "--status-file",
        type=str,
        default="output/run-summary.json",
        help="Path to run-summary.json for validation and per-output stats",
    )
    parser.add_argument(
        "--publish-state",
        choices=(
            "published",
            "changed",
            "published_changed",
            "metadata_only",
            "unchanged",
            "no-op",
            "failed",
            "no_publish",
            "not_published",
        ),
        default=None,
        help="Publish state override; otherwise read it from the run summary",
    )
    parser.add_argument(
        "--settings",
        type=str,
        default=None,
        help="Settings file used for notification thresholds",
    )
    parser.add_argument(
        "--github-verification-failed",
        action="store_true",
        help="Warn that the GitHub branch could not be verified after publishing",
    )
    args = parser.parse_args()

    if args.configs < 0:
        parser.error(f"--configs must be >= 0 (got {args.configs})")

    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")

    # The standalone CLI is a pipeline step: an unhandled exception here
    # surfaces as a traceback and a red job instead of the documented
    # "notification failed" exit code, and it hides which artefact was
    # unreadable.  The message still names the type so a genuine bug stays
    # debuggable.
    try:
        ok = _send_notification(
            configs_count=args.configs,
            countries=args.countries,
            subscription_file=args.file,
            status_file=args.status_file,
            publish_state=args.publish_state,
            settings_path=args.settings,
            github_verification_failed=args.github_verification_failed,
        )
    except Exception as exc:
        logger.error(
            "Notification aborted by %s: %s",
            type(exc).__name__,
            exc,
        )
        logger.debug("Notification traceback", exc_info=True)
        return 1
    if ok is None:
        return 0
    if ok:
        logger.info("Notification sent")
        return 0
    logger.warning("Notification failed")
    return 1


if __name__ == "__main__":
    sys.exit(main())
