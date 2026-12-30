"""Link-parsing stage."""

from __future__ import annotations

import contextlib
import logging
import os
from typing import Any, cast

import httpx

from src.parsers import PARSER_BY_SCHEME
from src.parsers import llm_fallback as llm_fallback_module
from src.parsers.base import Config, find_all_links
from src.parsers.llm_fallback import (
    LLMFallbackParser as _BaseLLMFallbackParser,
)
from src.parsers.llm_fallback import should_use_llm
from src.parsers.subscription import SubscriptionParser
from src.scheduler.context import PipelineContext, PipelineState
from src.scheduler.stages.base import PipelineStage
from src.sources.github import SourceBudget
from src.sources.list_types import normalize_list_type
from src.validators.country_filter import (
    detect_country_ex,
    normalize_country_code,
    remark_names_unsupported_country,
)

logger = logging.getLogger(__name__)


def _link_has_parser(link: str) -> bool:
    """Return ``True`` when a parser exists for the link's scheme.

    The LLM fallback checks the dispatcher because finding a link does not
    establish that its scheme has a parser. This only checks the scheme.
    """
    low = link.strip().lower()
    idx = low.find("://")
    return idx >= 0 and low[:idx] in PARSER_BY_SCHEME


def _result_files(result: Any) -> list[tuple[str, str]]:
    """Extract ``[(filename, content), ...]`` from a SourceResult."""
    files: Any = None
    if hasattr(result, "files"):
        files = result.files
    elif isinstance(result, dict):
        files = result.get("files")
    elif isinstance(result, list):
        files = result
    if not files:
        return []
    if isinstance(files, list):
        normalized: list[tuple[str, str]] = []
        for item in files:
            if isinstance(item, (list, tuple)) and len(item) >= 2:
                normalized.append((str(item[0]), str(item[1])))
            elif isinstance(item, dict):
                name = item.get("name") or item.get("filename")
                content = item.get("content")
                if name is not None and content is not None:
                    normalized.append((str(name), str(content)))
        return normalized
    return []


def _result_name(result: Any) -> str:
    """Best-effort source name for logging."""
    for attr in ("name", "source_name"):
        if hasattr(result, attr):
            val = getattr(result, attr)
            if val:
                return str(val)
    if isinstance(result, dict):
        for key in ("name", "source_name"):
            val = result.get(key)
            if val:
                return str(val)
    return "unknown"


def _geoip_priority(cfg: Config) -> int:
    """Sort key spending the capped API budget where it can keep servers.

    Configs whose remark already stamps an unsupported ISO code ("NO-01")
    are dropped by the country filter after a lookup anyway, so they sort
    last. Stable sort keeps parse order within each group; the free offline
    enrichment still covers everyone.
    """
    return 1 if remark_names_unsupported_country(getattr(cfg, "remark", None)) else 0


def _result_default_country(result: Any) -> str | None:
    """Best-effort default country hint carried by a source result.

    Only a supported 2-letter ISO code survives (mirrors
    ``SourceManager._source_default_country``): an unvalidated hint would
    otherwise be stamped onto ``Config.country`` when remark-based detection
    fails, producing bogus location files and filter verdicts.
    """
    raw: Any = None
    if hasattr(result, "default_country"):
        raw = result.default_country
    elif isinstance(result, dict):
        raw = result.get("default_country")
    return normalize_country_code(None if raw is None else str(raw))


class _RetryLimitedClient:
    def __init__(
        self,
        client: httpx.AsyncClient,
        owner: LLMFallbackParser,
    ) -> None:
        self._client = client
        self._owner = owner

    async def post(self, url: str, **kwargs: Any) -> httpx.Response:
        if self._owner._retry_attempts >= self._owner.max_retries:
            self._owner.http_attempts = max(0, self._owner.http_attempts - 1)
            return httpx.Response(
                status_code=400,
                request=httpx.Request("POST", url),
            )
        self._owner._retry_attempts += 1
        response = await self._client.post(url, **kwargs)
        if self._owner._retry_attempts >= self._owner.max_retries and (
            response.status_code == 429 or response.status_code >= 500
        ):
            response.status_code = 400
        return response

    async def aclose(self) -> None:
        await self._client.aclose()


class LLMFallbackParser(_BaseLLMFallbackParser):
    def __init__(
        self,
        *args: Any,
        max_retries: int = 3,
        **kwargs: Any,
    ) -> None:
        self.max_retries = max(1, max_retries)
        self._retry_attempts = 0
        self._retry_limited_client: _RetryLimitedClient | None = None
        super().__init__(*args, **kwargs)

    def set_retry_limit(self, max_retries: int) -> None:
        self.max_retries = max(1, max_retries)

    async def extract_links(self, text: str) -> list[str]:
        self._retry_attempts = 0
        return await super().extract_links(text)

    async def _get_client(self) -> httpx.AsyncClient:
        client = await super()._get_client()
        if self._retry_limited_client is None:
            self._retry_limited_client = _RetryLimitedClient(client, self)
        return cast(httpx.AsyncClient, self._retry_limited_client)

    async def aclose(self) -> None:
        self._retry_limited_client = None
        await super().aclose()


class LinkParser(PipelineStage):
    """Parse raw source text into ``Config`` objects grouped by list type."""

    def __init__(self, context: PipelineContext) -> None:
        self.context = context
        self.settings = context.settings
        #: One LLM fallback instance (and HTTP client) per parse stage; see
        #: the lazy construction in _llm_fallback.
        self._llm_parser: Any | None = None
        self._llm_calls_made = 0
        #: Per-source call counter for the LLM budget (source_name -> calls).
        self._llm_calls_per_source: dict[str, int] = {}

    async def aclose(self) -> None:
        """Release the shared LLM client, if one was created."""
        parser = self._llm_parser
        self._llm_parser = None
        if parser is None:
            return
        closer = getattr(parser, "aclose", None)
        if closer is None:
            return
        with contextlib.suppress(Exception):
            await closer()

    async def run(
        self,
        state: PipelineState,
        context: PipelineContext | None = None,
    ) -> PipelineState:
        # The LLM budget is per RUN, not per parser instance. The stage object
        # outlives a run in --continuous mode and in every library/test reuse
        # (a caller drives ``run()`` twice on one LinkParser), so without this
        # reset the second run inherited the first run's paid-call counters and
        # reported the budget as already exhausted — the LLM fallback silently
        # did nothing for the rest of the process lifetime.
        self._llm_calls_made = 0
        self._llm_calls_per_source = {}
        grouped = await self.parse_all_by_list(state.sources)
        state.parsed = grouped
        total = sum(len(cfgs) for cfgs in grouped.values())
        logger.info(
            "Parsed %d configs total across %d list group(s).",
            total,
            len(grouped),
        )
        return state

    def _prepare_links(
        self,
        links: list[str],
        budget: SourceBudget,
        max_links_per_file: int,
        max_link_chars: int,
    ) -> tuple[list[str], int]:
        prepared: list[str] = []
        candidates = links[:max_links_per_file]
        dropped = max(0, len(links) - len(candidates))
        for index, link in enumerate(candidates):
            if len(link) > max_link_chars:
                dropped += 1
                continue
            byte_count = len(link.encode("utf-8", errors="replace"))
            if budget.charge(byte_count=byte_count, link_count=1):
                prepared.append(link)
                continue
            dropped += len(candidates) - index
            break
        return prepared, dropped

    async def parse_all_by_list(self, results: list[Any]) -> dict[str, list[Config]]:
        """Parse all source results grouped by normalized list type."""
        grouped: dict[str, list[Config]] = {}
        sub_parser = SubscriptionParser()
        source_settings = self.settings.section("sources")
        total_budget = SourceBudget(
            max_bytes=self.settings.as_int(
                source_settings.get("max_total_link_bytes"),
                64 * 1024 * 1024,
                minimum=1,
            ),
            max_links=self.settings.as_int(
                source_settings.get("max_total_links"),
                100_000,
                minimum=1,
            ),
        )
        max_links_per_file = self.settings.as_int(
            source_settings.get("max_links_per_file"),
            20_000,
            minimum=1,
        )
        max_link_chars = self.settings.as_int(
            source_settings.get("max_link_chars"),
            16_384,
            minimum=1,
        )

        for result in results:
            list_type = normalize_list_type(getattr(result, "list_type", "mixed"))
            files = _result_files(result)
            source_name = _result_name(result)

            for filename, content in files:
                if not content or not content.strip():
                    continue

                links = await self.extract_links(
                    sub_parser,
                    content,
                    filename,
                    source_name,
                )
                extracted_count = len(links)
                links, dropped = self._prepare_links(
                    links,
                    total_budget,
                    max_links_per_file,
                    max_link_chars,
                )
                if dropped:
                    logger.warning(
                        "Source %s (%s): dropped %d/%d extracted links before parsing",
                        source_name,
                        filename,
                        dropped,
                        extracted_count,
                    )
                if not links:
                    logger.debug("No links found in %s (%s).", filename, source_name)
                    continue

                parsed_here = 0
                bucket = grouped.setdefault(list_type, [])
                for link in links:
                    cfg = self.parse_one_link(link)
                    if cfg is not None:
                        source_default_country = _result_default_country(result)
                        if source_default_country:
                            cfg.source_default_country = source_default_country
                        cfg.source_name = source_name
                        cfg.source_file = filename
                        bucket.append(cfg)
                        parsed_here += 1
                logger.debug(
                    "Parsed %d/%d links from %s (%s, %s).",
                    parsed_here,
                    len(links),
                    filename,
                    source_name,
                    list_type,
                )

        # Optional GeoIP enrichment for configs without a detected country.
        vcfg = self.settings.section("validator")
        if self.settings.as_bool(vcfg.get("geoip_enabled"), False):
            all_configs = [cfg for bucket in grouped.values() for cfg in bucket]
            to_enrich = [cfg for cfg in all_configs if self._needs_geoip(cfg)]
            if len(to_enrich) > 1:
                # Spend the capped API budget where it can keep servers:
                # configs whose remark already stamps an unsupported ISO
                # code ("NO-01") are dropped by the country filter after
                # the lookup anyway, so they go last. Stable sort keeps
                # parse order within each group; offline enrichment (free)
                # still covers everyone.
                to_enrich.sort(key=_geoip_priority)
            api_url = str(vcfg.get("geoip_api_url") or "").strip()
            mmdb_file = str(vcfg.get("geoip_mmdb_file") or "")
            offline_path = (
                await self._ensure_offline_geoip(vcfg, mmdb_file) if mmdb_file else None
            )
            if offline_path:
                try:
                    from src.validators.geoip import enrich_configs_geoip_offline

                    await enrich_configs_geoip_offline(to_enrich, offline_path)
                    enriched = sum(1 for cfg in to_enrich if cfg.country is not None)
                    logger.info(
                        "GeoIP (offline) enriched %d/%d configs.",
                        enriched,
                        len(to_enrich),
                    )
                except Exception as exc:
                    logger.warning("Offline GeoIP enrichment failed: %s", exc)
            elif to_enrich and api_url:
                # ip-api.com allows 45 req/min, so enrichment is throttled and
                # its duration grows linearly with the number of distinct
                # addresses. Cap the batch instead of letting a large parse
                # stall the run for hours; skipped configs simply keep
                # country=None. This is only the fallback for runs without a
                # usable offline database.
                rpm = self.settings.as_float(
                    vcfg.get("geoip_requests_per_minute"),
                    40.0,
                    minimum=1.0,
                )
                max_lookups = self.settings.as_int(
                    vcfg.get("geoip_max_lookups"),
                    300,
                    minimum=1,
                )
                # enrich_configs_geoip() groups configs by resolved address and
                # spends one request per group, so the cap must count addresses:
                # capping configs would drop whole servers without saving a
                # single request.
                addresses = list(dict.fromkeys(cfg.address for cfg in to_enrich))
                if len(addresses) > max_lookups:
                    logger.warning(
                        "GeoIP: %d addresses need a country but the per-run cap "
                        "is %d (%.0f req/min); enriching the first %d, skipping "
                        "%d.",
                        len(addresses),
                        max_lookups,
                        rpm,
                        max_lookups,
                        len(addresses) - max_lookups,
                    )
                    kept = set(addresses[:max_lookups])
                    to_enrich = [cfg for cfg in to_enrich if cfg.address in kept]
                if to_enrich:
                    try:
                        from src.validators.geoip import enrich_configs_geoip

                        await enrich_configs_geoip(
                            to_enrich,
                            api_url=api_url,
                            requests_per_minute=rpm,
                        )
                        enriched = sum(
                            1 for cfg in to_enrich if cfg.country is not None
                        )
                        logger.info(
                            "GeoIP enriched %d/%d configs.",
                            enriched,
                            len(to_enrich),
                        )
                    except Exception as exc:
                        logger.warning("GeoIP enrichment failed: %s", exc)

        return grouped

    async def _ensure_offline_geoip(
        self, vcfg: dict[str, Any], mmdb_file: str
    ) -> str | None:
        """Return the resolved database path when an offline mmdb is ready.

        Downloads the pinned artifact once when it is missing; failures fall
        back to the (capped) API enrichment instead of failing the parse.
        """
        try:
            from src.validators.geoip import ensure_geoip_database

            return await ensure_geoip_database(
                path=mmdb_file,
                url=str(vcfg.get("geoip_mmdb_url") or ""),
                sha256=str(vcfg.get("geoip_mmdb_sha256") or "") or None,
            )
        except Exception as exc:
            logger.warning("Offline GeoIP database unavailable: %s", exc)
            return None

    @staticmethod
    def _needs_geoip(cfg: Config) -> bool:
        """Return ``True`` when only a GeoIP lookup can give this config a country.

        No parser ever sets ``Config.country``, so testing ``country is None``
        here selected *every* parsed config and the ``geoip_max_lookups`` budget
        was spent on the first N addresses in parse order — usually servers
        whose remark already names the country. The same detection the country
        filter runs later (:func:`detect_country` plus the source's
        ``default_country``) therefore decides who actually needs a lookup.

        Only a *remark-derived* stamp is settled here. A hostname match
        ("de01.example.com") is an inference about where a domain points and
        is wrong often enough to matter — hostings stamp the fronting POP into
        the name, so a German-looking host can front anything — so it is left
        for GeoIP to confirm or correct instead of being frozen into
        ``Config.country`` here. Stamping it would have disabled the very
        lookup that can get the answer right, and the offline mmdb backend is
        unlimited, so the extra lookups cost nothing. When GeoIP is disabled
        or cannot resolve the address the country filter still applies the same
        hostname rule later, so a weak guess is never lost — only deferred.

        A remark-derived stamp is assigned to ``cfg.country`` before
        returning: computing it and discarding it made the country filter
        re-run the identical (regex-heavy) detection over the whole corpus a
        second time, and ``filter_countries`` already skips configs whose
        country is set.

        Args:
            cfg: Freshly parsed config.

        Returns:
            ``True`` when no free source of a country code is available.
        """
        if cfg.country is not None or getattr(cfg, "source_default_country", None):
            return False
        match = detect_country_ex(
            cfg.remark,
            getattr(cfg, "address", None),
            getattr(cfg, "sni", None),
            getattr(cfg, "host", None),
        )
        if match is not None and match.remark_only:
            cfg.country = match.code
            return False
        return True

    async def extract_links(
        self,
        sub_parser: SubscriptionParser,
        content: str,
        filename: str,
        source_name: str,
    ) -> list[str]:
        """Extract proxy links from a content blob."""
        try:
            is_sub = sub_parser.is_subscription(content)
        except Exception as exc:
            logger.debug(
                "is_subscription raised for %s (%s): %s — treating as raw.",
                filename,
                source_name,
                exc,
            )
            is_sub = False

        if is_sub:
            try:
                links = sub_parser.parse_subscription(content) or []
                logger.debug(
                    "Subscription blob %s (%s) -> %d links.",
                    filename,
                    source_name,
                    len(links),
                )
                return [ln for ln in links if isinstance(ln, str) and ln]
            except Exception as exc:
                logger.warning(
                    "SubscriptionParser.parse_subscription failed for %s (%s): %s — falling back to find_all_links.",  # noqa: E501
                    filename,
                    source_name,
                    exc,
                )

        links = find_all_links(content)

        if not any(_link_has_parser(link) for link in links):
            # A match without a registered scheme must not suppress fallback
            # for the surrounding text. Keep the original links for parsing.
            links = links + await self.llm_fallback(
                content, filename, source_name, regex_links=links
            )

        return links

    async def llm_fallback(
        self,
        content: str,
        filename: str,
        source_name: str,
        regex_links: list[str] | None = None,
    ) -> list[str]:
        """Try LLM extraction when regex found 0 parseable links."""
        lcfg = self.settings.section("llm")
        if not self.settings.as_bool(lcfg.get("enabled"), False):
            return []

        api_key_env = lcfg.get("api_key_env", "LLM_API_KEY")
        api_key = os.environ.get(api_key_env, "")
        if not api_key:
            logger.debug("LLM fallback skipped: no API key in env %s", api_key_env)
            return []

        max_calls = self.settings.as_int(lcfg.get("max_calls_per_run"), 50, minimum=0)
        if max_calls <= 0:
            logger.debug("LLM fallback disabled: max_calls_per_run is 0")
            return []
        if self._llm_calls_made >= max_calls:
            # Without a ceiling, 50 unparsable files x 20 sources sent hundreds
            # of 100k-char prompts (x3 retries) per run — paid API calls with
            # no bound.
            logger.warning(
                "LLM fallback budget exhausted (%d calls); skipping %s.",
                max_calls,
                filename,
            )
            return []
        # Per-source cap: one hostile source publishing 50 link-free files
        # would otherwise burn the ENTIRE run budget, starving legitimate
        # messy sources that arrive later.
        max_per_source = self.settings.as_int(
            lcfg.get("max_calls_per_source"), 10, minimum=0
        )
        source_key = source_name or "<unnamed>"
        source_used = self._llm_calls_per_source.get(source_key, 0)
        if max_per_source > 0 and source_used >= max_per_source:
            logger.warning(
                "LLM fallback per-source budget exhausted (%d calls for %s); "
                "skipping %s.",
                max_per_source,
                source_key,
                filename,
            )
            return []
        run_remaining = max_calls - self._llm_calls_made
        source_remaining = (
            max_per_source - source_used if max_per_source > 0 else run_remaining
        )
        retry_limit = min(
            run_remaining,
            source_remaining,
            max(1, int(llm_fallback_module._MAX_RETRIES)),
        )

        provider = lcfg.get("provider", "gemini")
        model = lcfg.get("model", "gemini-2.0-flash")
        min_text_length = self.settings.as_int(
            lcfg.get("min_text_length"),
            100,
            minimum=0,
        )

        if not should_use_llm(
            content,
            [ln for ln in (regex_links or []) if _link_has_parser(ln)],
            min_text_length=min_text_length,
        ):
            return []
        # Charge budgets only for real attempts: short files below
        # min_text_length used to burn per-source quota without one API call.
        try:
            calls_before = int(getattr(self._llm_parser, "http_attempts", 0) or 0)
        except (TypeError, ValueError):
            calls_before = 0
        charged = False

        logger.info(
            "Trying LLM fallback for %s (%s) — regex found 0 links in %d chars.",
            filename,
            source_name,
            len(content),
        )

        try:
            # ONE parser (and therefore one HTTP client and one SSRF check)
            # per parse stage, not one per file: a fresh instance reset the
            # api_base verification and re-opened a connection every time.
            if self._llm_parser is None:
                self._llm_parser = LLMFallbackParser(
                    provider=provider,
                    model=model,
                    api_key=api_key,
                    max_retries=retry_limit,
                )
            set_retry_limit = getattr(self._llm_parser, "set_retry_limit", None)
            if callable(set_retry_limit):
                set_retry_limit(retry_limit)
            links = await self._llm_parser.extract_links(content)
            # Charge paid HTTP attempts, not files: one budget unit used to
            # cover up to _MAX_RETRIES paid calls on 429/5xx, so a few
            # flaky files burned the whole run budget. extract_links adds
            # nothing on pre-HTTP failures — those stay a single unit.
            try:
                spent = int(getattr(self._llm_parser, "http_attempts", 0) or 0)
                spent -= calls_before
            except (TypeError, ValueError):
                spent = 1
            spent = min(retry_limit, max(1, spent))
            self._llm_calls_made += spent
            self._llm_calls_per_source[source_key] = (
                self._llm_calls_per_source.get(source_key, 0) + spent
            )
            charged = True
        except Exception as exc:
            # extract_links raised AFTER the HTTP attempt: the paid call
            # already happened, so the budget must still be charged —
            # otherwise one hostile file could burn unlimited paid calls.
            if not charged:
                try:
                    spent_on_fail = int(
                        getattr(self._llm_parser, "http_attempts", 0) or 0
                    )
                    spent_on_fail -= calls_before
                except (TypeError, ValueError):
                    spent_on_fail = 1
                spent_on_fail = min(retry_limit, max(1, spent_on_fail))
                self._llm_calls_made += spent_on_fail
                self._llm_calls_per_source[source_key] = (
                    self._llm_calls_per_source.get(source_key, 0) + spent_on_fail
                )
            logger.warning(
                "LLM fallback failed for %s (%s): %s",
                filename,
                source_name,
                exc,
            )
            return []

        if links:
            logger.info(
                "LLM fallback extracted %d links from %s (%s).",
                len(links),
                filename,
                source_name,
            )
        return links

    @staticmethod
    def parse_one_link(link: str) -> Config | None:
        """Parse a single link via O(1) scheme dispatch."""
        low = link.strip().lower()
        idx = low.find("://")
        if idx < 0:
            return None
        parser = PARSER_BY_SCHEME.get(low[:idx])
        if parser is None:
            logger.warning(
                "No parser for scheme %r — link skipped.",
                low[:idx],
            )
            return None
        try:
            return parser.parse(link)
        except Exception as exc:
            logger.debug("Parser %s raised on link: %s", type(parser).__name__, exc)
            return None
