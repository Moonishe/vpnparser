"""Output generation for Happ and other VPN clients.

Happ (and most VPN clients) consume subscriptions in two formats:
- Base64 subscription: base64(all_links_joined_by_newline)
- Plain text: all links joined by newline (some clients prefer this)
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import json
import logging
import os
import re
import tempfile
from urllib.parse import quote, unquote

from src.parsers.base import (
    LINE_BOUNDARY_CHARS,
    Config,
    _safe_unquote,
    drop_surrogates,
    extract_remark,
    has_surrogate,
    publish_gate,
)
from src.repo_info import github_repo_slug
from src.utils.paths import resolve_safe_output_path
from src.validators.country_filter import country_stamp, detect_country

logger = logging.getLogger(__name__)

#: Characters a published line may never contain: the C0 control block and DEL
#: (a link must be printable — nothing renders these), plus EVERY character
#: ``str.splitlines()`` breaks on. The second half is the part that is easy to
#: miss and expensive to get wrong: U+0085, U+2028 and U+2029 are letters to
#: the eye and line breaks to every reader of the published file. See
#: :func:`_safe_raw_link` for what that costs when one slips into a remark.
_UNSAFE_LINK_CHARS = (
    frozenset(chr(code) for code in range(0x20))
    | frozenset({chr(0x7F)})
    | LINE_BOUNDARY_CHARS
)

#: Characters a re-encoded remark keeps literal. Deliberately conservative:
#: ``quote`` escapes everything that could be read as a separator or as the
#: start of an escape, and a remark has no reason to carry any of them
#: literally once it is being rewritten anyway.
_REMARK_SAFE_CHARS = " !#$&'()*+,-./:;=?@[]^_`{|}~"

# Watermark config — shown first in Happ as a "title" entry.
# Uses a dummy vmess link with the configured GitHub repo name as remark.
# The server (0.0.0.0:1) is not real — it's just a display marker.


def _repo_slug() -> str:
    """Return owner/repo for display in subscription clients."""
    return github_repo_slug()


def _watermark_payload() -> dict[str, object]:
    return {
        "v": "2",
        "ps": _repo_slug(),
        "add": "0.0.0.0",
        "port": "1",
        "id": "00000000-0000-0000-0000-000000000000",
        "aid": 0,
        "scy": "auto",
        "net": "tcp",
        "type": "none",
        "tls": "none",
    }


def _watermark_link() -> str:
    """Build the display-only vmess watermark from the current repo env.

    Computed on every call (cheap) so changes to GITHUB_OWNER/GITHUB_REPO
    after import — e.g. in tests — are reflected. Avoids import-time side
    effects.
    """
    return "vmess://" + base64.b64encode(
        json.dumps(_watermark_payload()).encode("utf-8"),
    ).decode("utf-8")


def is_watermark_vmess(line: str) -> bool:
    """True for the display-only vmess watermark line.

    Detection is structural (the decoded payload's ``add`` equals 0.0.0.0)
    rather than an exact string match against :func:`_watermark_link`: the
    watermark's remark embeds the repo slug of whichever environment wrote
    the file, so a fast-track run elsewhere used to miss it, re-validate the
    dummy server as a real config and publish it.
    """
    if not isinstance(line, str) or not line.startswith("vmess://"):
        return False
    body = line[len("vmess://") :].split("#", 1)[0].split("?", 1)[0].strip()
    # Normalise like _vmess_with_country: the wild mixes standard and
    # URL-safe alphabets, drops padding and glues whitespace/BOM noise.
    body = re.sub(
        r"[\s\ufeff\u200b\u200c\u200d\u200e\u200f\u202a-\u202e\u2060]+", "", body
    )
    body = body.replace("-", "+").replace("_", "/")
    padded = body + "=" * (-len(body) % 4)
    try:
        payload = json.loads(base64.b64decode(padded).decode("utf-8"))
    except Exception:
        return False
    if not isinstance(payload, dict):
        return False
    return str(payload.get("add", "")) == "0.0.0.0"


def _safe_raw_link(raw_link: str, *, warn: bool = True) -> str | None:
    """Return *raw_link* only when it is a single clean, encodable line.

    ``raw_link`` is rebuilt from untrusted source content (remarks, query
    parameters). A link carrying a line boundary would inject arbitrary lines
    into the published subscription file, so it is dropped with a warning
    instead.

    "Line boundary" means **everything ``str.splitlines()`` breaks on**, not
    the ASCII control block: alongside ``\\n``/``\\r``/``\\v``/``\\f`` and the
    C0 controls that includes U+0085 NEL, U+2028 LINE SEPARATOR and U+2029
    PARAGRAPH SEPARATOR, which are ordinary-looking text to a reader and a line
    break to every consumer of the published file. They are invisible in a
    subscription diff and impossible to spot in a client, and they are reached
    without any encoding: a remark arrives percent-decoded, a vmess ``ps`` is
    carried verbatim in the payload, and both are re-emitted into the link
    fragment. Such a link used to pass the check, split into two lines on the way
    out, and took the whole batch down with it: the output validator read
    "decoded subscription contains a non-link line" and cleared ``plan.paths``,
    which drops the run summary too, while the fast-track reparse silently lost
    the country label the revalidation depends on. ``LINE_BOUNDARY_CHARS`` is the
    single definition of the set; DEL stays refused although ``splitlines()``
    ignores it, because it is just as unprintable in a link.

    The fragment and the credential are treated differently, and that asymmetry
    is the point. A byte the source encoding could not represent survives
    decoding as U+DC80-U+DCFF (see :func:`src.utils.http.read_limited_text`), so
    the decision is made here on the real bytes instead of on a U+FFFD that
    reads as ordinary text:

    * in the **credential** region (everything before ``#``) such a byte is
      refused, with the reason logged. U+FFFD is a DIFFERENT PASSWORD, and the
      raw byte cannot be spelled in a text artifact at all — so there is no
      third option, and a link that cannot be reproduced is not published. It
      was published before (as U+FFFD) and could not connect in any client;
    * in the **fragment** the byte is cosmetic: it is the display name, and any
      client reading the published file as UTF-8 renders it as ``�`` anyway.
      It is already dropped to U+FFFD by
      :func:`~src.parsers.base._normalize_remark` on the way in, and a name
      that renders as ``�`` must not cost the working server behind it.

    ``warn=False`` is for the counting traversal (:func:`is_publishable`):
    the writer already walked the same pool and logged the drop, and a source
    shipping thousands of injected links must not produce the same warning once
    per output file.
    """
    if not isinstance(raw_link, str) or not raw_link:
        return None
    if any(char in _UNSAFE_LINK_CHARS for char in raw_link):
        if warn:
            logger.warning(
                "Dropped raw_link containing a line boundary or control "
                "character (length %d).",
                len(raw_link),
            )
        return None
    if has_surrogate(raw_link):
        head, separator, fragment = raw_link.partition("#")
        if has_surrogate(head):
            if warn:
                logger.warning(
                    "Dropped raw_link whose credential carries a byte the source "
                    "encoding could not represent (length %d): publishing it "
                    "would hand subscribers a different password.",
                    len(raw_link),
                )
            return None
        if separator:
            # Cosmetic: the name renders as U+FFFD, the endpoint is untouched.
            raw_link = f"{head}{separator}{drop_surrogates(fragment)}"
    return raw_link


def _cap_link_fragment(link: str) -> str | None:
    """Cap the raw ``#fragment`` of *link* at 256 chars (extract_remark bound).

    For links returned untouched by country stamping: an unbounded fragment
    must not ride into published artifacts just because no code was appended.
    A non-string link is junk input and fails closed to ``None`` instead of
    raising ``AttributeError`` inside the writer loop.

    The cap counts DECODED characters, because that is what
    :data:`~src.parsers.base._MAX_REMARK_CHARS` bounds and what
    :func:`~src.parsers.base.extract_remark` measures after unquoting. Cutting
    the encoded text at 256 instead was much stricter than the parser (a
    Cyrillic remark is three bytes per character, so it was truncated at ~85
    characters) and could slice through a ``%XX`` escape, leaving a dangling
    "%" the client reads as a literal character.
    """
    if not isinstance(link, str):
        return None
    head, sep, frag = link.partition("#")
    if not sep:
        # A vmess link carries its display name in the payload's ``ps`` rather
        # than in a fragment, so there is no ``#`` to partition on and the
        # early return below let a 400-character name straight through —
        # extract_remark's 256-char bound applies to that field too, and every
        # other path through this function enforces it. Every other scheme's
        # name lives in the fragment, and a link with no fragment has no name
        # to bound, so only vmess needs the round trip.
        if link.startswith("vmess://"):
            return _cap_vmess_ps(link)
        return link
    decoded = _safe_unquote(frag)
    if len(decoded) <= 256:
        # The DECODED remark is already within the bound, so the fragment is
        # returned byte-for-byte as the source wrote it. An encoded fragment
        # may well be longer than 256 characters while decoding to far fewer:
        # a Cyrillic character is three bytes, i.e. nine characters once
        # percent-encoded, and cutting the encoded text at 256 truncated such
        # a remark to roughly a quarter of its allowance.
        return link
    # Over the bound: re-encode the truncated remark. Re-encoding is what makes
    # the cut safe (it cannot land inside a %XX escape) and keeps the bound in
    # the same units extract_remark measures.
    return f"{head}#{quote(decoded[:256], safe=_REMARK_SAFE_CHARS)}"


def _vmess_payload(link: str) -> tuple[dict[str, object], str, str] | None:
    """Decode a vmess link into ``(payload, query_sep, query)``, or ``None``.

    Shared by the two rewriting paths (:func:`_cap_vmess_ps` and
    :func:`_vmess_with_country`) so both read the payload the same way the
    parser does — the same noise stripping, the same percent-decoding, the
    same padding repair.
    """
    body, _sep, _fragment = link[len("vmess://") :].partition("#")
    body, query_sep, query = body.partition("?")
    payload = re.sub(
        r"[\s\ufeff\u200b\u200c\u200d\u200e\u200f\u202a-\u202e\u2060]+",
        "",
        unquote(body),
    )
    normalized = payload.replace("-", "+").replace("_", "/")
    try:
        obj = json.loads(
            base64.b64decode(normalized + "=" * (-len(normalized) % 4)).decode(
                "utf-8",
                errors="replace",
            )
        )
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return None
    if not isinstance(obj, dict):
        return None
    return obj, query_sep, query


def _cap_vmess_ps(link: str) -> str:
    """Cap a vmess ``ps`` at 256 characters, leaving the link intact otherwise.

    A payload that does not decode is returned unchanged: an over-long name is
    cosmetic, a corrupted link is a lost server.
    """
    parsed = _vmess_payload(link)
    if parsed is None:
        return link
    obj, query_sep, query = parsed
    ps_key = next((key for key in obj if str(key).strip().lower() == "ps"), None)
    if ps_key is None:
        return link
    ps = obj.get(ps_key)
    # Panels sometimes emit a numeric ps (a long integer id). It is still a
    # display name and still subject to the 256-char bound, so normalise it to
    # text before measuring instead of returning the link uncapped.
    ps_text = ps if isinstance(ps, str) else str(ps)
    if isinstance(ps, str) and len(ps_text) <= 256:
        return link
    obj[ps_key] = ps_text[:256]
    _drop_surrogates_in_place(obj)
    encoded = base64.b64encode(
        json.dumps(obj, ensure_ascii=False).encode("utf-8")
    ).decode("ascii")
    return f"vmess://{encoded}{query_sep}{query}"


def _drop_surrogates_in_place(obj: dict[str, object]) -> None:
    """Replace lone surrogates so ``json.dumps(...).encode()`` cannot raise."""
    for key, value in obj.items():
        if isinstance(value, str) and has_surrogate(value):
            obj[key] = drop_surrogates(value)


def _vmess_with_country(link: str, code: str) -> str | None:
    """Stamp *code* into a vmess link's ``ps`` field, best effort.

    Vmess carries its display name in the base64 JSON payload rather than a
    URL fragment; some clients ignore fragments on vmess:// links entirely.
    Any payload that does not decode cleanly is returned unchanged — a lost
    country label is better than a corrupted subscription entry.  The URL
    fragment (when present) is preserved verbatim on output: dropping it
    silently truncated remarks some clients still display.
    """
    try:
        # The payload may carry a ``?query`` tail (vmess://BASE64?allowInsecure=1).
        # It has to be cut off before the base64 decode — "?" is not in the
        # alphabet — and re-attached afterwards, or the link loses its country
        # label (and silently keeps no stamp at all) whenever a panel appends
        # one. Same split is_watermark_vmess() already does. ``_vmess_payload``
        # also applies the noise stripping and the percent-decoding the parser
        # does, so this path and the parser agree on the spelling of a payload.
        _head, sep, fragment = link[len("vmess://") :].partition("#")
        parsed = _vmess_payload(link)
        if parsed is None:
            return _cap_link_fragment(link)
        obj, query_sep, query = parsed
        # The parser treats vmess JSON keys CASE-INSENSITIVELY (it lowercases
        # them), so a payload spelling the name "PS" is read from there. Writing
        # a second "ps" key next to it produced a payload with BOTH: the
        # reparser reads whichever comes first ("PS"), i.e. the UNSTAMPED name,
        # so the country label was lost and the fast-track filter dropped the
        # config. The existing key is rewritten in place, whatever its case.
        ps_key = next(
            (key for key in obj if str(key).strip().lower() == "ps"),
            "ps",
        )
        ps = str(obj.get(ps_key) or "")
        name = ps or extract_remark(fragment)
        if detect_country(name) is not None:
            return _cap_link_fragment(link)
        # Keep the country suffix when capping: without it the label the
        # fast-track reparse depends on was chopped off a long ps.
        stamp = country_stamp(code)
        stamped = f"{name}-{stamp}" if name else stamp
        if len(stamped) > 256:
            keep = 256 - len(stamp) - 1
            stamped = f"{name[:keep]}-{stamp}" if keep > 0 else stamp
        obj[ps_key] = stamped
        # The payload's own ``ps`` is re-read here, so it can still carry the
        # character a strict encode cannot spell (a lone surrogate from a
        # ``\uXXXX`` escape). ``json.dumps(..., ensure_ascii=False).encode(
        # "utf-8")`` then raised UnicodeEncodeError — a ValueError subclass, so
        # the handler below swallowed it and returned the link with NO country
        # suffix, which is the label the fast-track reparse depends on. Dropping
        # it to U+FFFD keeps the stamp; the config itself is refused by
        # publish_gate if the surrogate sits in a field that matters.
        # Every string field, not a fixed list: a surrogate in an unlisted key
        # ("scy", "net", "type") still made the encode below raise, and the
        # handler returned the link with NO country suffix — exactly the
        # symptom this cleaning exists to prevent.
        _drop_surrogates_in_place(obj)
        encoded = base64.b64encode(
            json.dumps(obj, ensure_ascii=False).encode("utf-8")
        ).decode("ascii")
        out = f"vmess://{encoded}{query_sep}{query}"
        if sep and fragment:
            out = f"{out}#{fragment}"
        # The URL fragment is preserved verbatim (see docstring), so it needs
        # the same 256-char cap every other stamped/un-stamped path applies —
        # a long source fragment used to ride into the published artifact
        # untouched here.
        return _cap_link_fragment(out)
    except (binascii.Error, UnicodeDecodeError, ValueError, json.JSONDecodeError):
        return _cap_link_fragment(link)


def _with_country_fragment(config: Config) -> str | None:
    """Return the config's raw_link with an explicit country label appended.

    The hourly fast-track revalidation reparses the published subscription,
    where the source's ``default_country`` hint no longer exists and remarks
    are often opaque numbers ("5777") that carry no country. Without a
    country the country filter drops the config before it is even probed,
    so every fast-track run shrank the published set (observed: 167 → 33
    within hours). Stamping the ISO code into the link makes the label
    survive the publish → reparse round-trip for clients as well.
    """
    link = getattr(config, "raw_link", None)
    country = getattr(config, "country", None)
    if not isinstance(link, str) or not link:
        return None
    if not isinstance(country, str) or not country.strip():
        return _cap_link_fragment(link)
    from src.validators.country_filter import normalize_country_code

    code = normalize_country_code(country)
    if code is None:
        # A junk/unsupported country must never be stamped: "#XX" is not a
        # label the country filter sanctions, and it would create location
        # files the filter never allows while hiding the missing label.
        return _cap_link_fragment(link)
    try:
        remark = getattr(config, "remark", "")
        remark_text = remark if isinstance(remark, str) else ""
        if detect_country(remark_text) is not None:
            return _cap_link_fragment(link)
    except Exception:
        return _cap_link_fragment(link)
    scheme = link.split("://", 1)[0].lower() if "://" in link else ""
    if scheme == "vmess":
        return _vmess_with_country(link, code)
    head, sep, frag = link.partition("#")
    # ``country_stamp``, not a bare code: for the nine codes that double as
    # English words (US, IN, ID, ...) detect_country needs a structural
    # delimiter right after the code, and end-of-fragment is not one — the
    # stamp was written but never read back, so the config lost its country on
    # the fast track and the filter dropped it.
    stamp = country_stamp(code)
    if not sep or not frag:
        return f"{head}#{stamp}"
    # Cap the decoded remark, not its percent-encoded spelling: cutting the
    # encoded text can split a %XX escape and drops non-ASCII characters long
    # before the 256-character parser bound.
    new_frag = f"{frag}-{stamp}"
    if len(_safe_unquote(new_frag)) > 256:
        keep = 256 - len(stamp) - 1
        new_frag = f"{_safe_unquote(frag)[:keep]}-{stamp}" if keep > 0 else stamp
        # Re-encoding a truncated remark must not launder a control character
        # into %XX: _safe_raw_link checks the ENCODED link, so a literal C0
        # char in the retained prefix would otherwise be published while the
        # same char in a short remark withholds the whole slice.
        if any(char in _UNSAFE_LINK_CHARS for char in new_frag):
            return None
        return f"{head}#{quote(new_frag, safe=_REMARK_SAFE_CHARS)}"
    return f"{head}#{new_frag}"


def published_link(
    config: Config,
    *,
    allow_insecure_tls: bool = False,
    warn: bool = True,
) -> str | None:
    """The exact line *config* contributes to a subscription file, or ``None``.

    One place decides membership, so the writer and every counter that reports
    on the writer cannot drift apart. Three refusals, in this order:

    1. a config validation explicitly marked dead (``is_alive is False``) — a
       failed liveness verdict must never be republished;
    2. a config :func:`~src.parsers.base.publish_gate` refuses (an unprobeable
       transport, an inexpressible TCP header, or a link asking to skip
       certificate verification without the operator's opt-in);
    3. a link carrying a control character, which would inject extra lines
       into the published file.

    The control-character check runs on the **country-stamped** link, because
    that is the text that lands in the file. It is not the same string as
    ``raw_link``: stamping appends the country and caps the fragment at 256
    chars, so a source remark longer than the cap whose control character sits
    *past* the cap is published (the character is chopped off) while a check
    against the bare ``raw_link`` reports it dropped. Counting the bare link
    therefore under-counted the file, and :meth:`_validate_base64_output`
    compares the decoded line count against the recorded one — a mismatch
    invalidates the whole batch, so an honest-looking summary emptied the
    publish set.

    Args:
        config: The config about to be written.
        allow_insecure_tls: The operator's
            :data:`~src.parsers.base.ALLOW_INSECURE_TLS_SETTING` value.
        warn: Emit the per-config reasons. The writer asks for them; the
            counting predicate does not, so one dropped config is one log
            line rather than one per traversal.
    """
    if config is None:
        return None
    if getattr(config, "is_alive", None) is False:
        return None
    gate = publish_gate(config, allow_insecure_tls=allow_insecure_tls)
    if not gate.allowed:
        if warn:
            logger.debug(
                "Omitting %s:%s from the subscription: %s.",
                config.address,
                config.port,
                gate.reason,
            )
        return None
    link = _with_country_fragment(config)
    if not link:
        return None
    return _safe_raw_link(link, warn=warn)


def is_publishable(
    config: Config,
    *,
    allow_insecure_tls: bool = False,
) -> bool:
    """Whether *config* counts toward a published subscription.

    The single shared predicate: the plain/base64 writers, the run summary
    (``_record_output_stats``, so the combined, split and mix counts) and the
    per-country location counts all answer through it, so a count can never
    claim a config the file does not hold. See :func:`published_link` for the
    refusals; this wrapper suppresses the warnings because it runs once per
    output file per config.

    The Mihomo twin applies the same :func:`~src.parsers.base.publish_gate`
    half and then its own expressibility check, and copies its writer's
    returned count verbatim rather than recounting — so it cannot drift either.
    """
    return (
        published_link(
            config,
            allow_insecure_tls=allow_insecure_tls,
            warn=False,
        )
        is not None
    )


def _plain_links(
    configs: list[Config],
    *,
    allow_insecure_tls: bool = False,
) -> list[str]:
    """Return the watermark plus every publishable link, in emission order.

    Single source of truth for both the file content and the count reported
    by :func:`write_subscription`. These used to be two independent traversals
    of the same helpers, so every config paid for country stamping, the
    control-character check and the "dropped raw_link" warning twice, and any
    future divergence between them would have made the reported count lie
    about what the file contains.

    Membership is :func:`published_link`, the same predicate
    :func:`is_publishable` (and therefore the run summary and the per-country
    location counts) uses — see its docstring for the refusals and for why the
    control-character check has to run on the stamped link.

    :func:`publish_gate` is the twin-wide gate: a config the pipeline cannot
    verify — one that asks to skip certificate verification (without an
    operator opt-in), one on the HTTP/2 transport, one whose TCP header
    obfuscation no writer here implements — is dropped here even when no L3
    stage ran (``xray_enabled: false``, a fast-track reparse, a hand-built
    list). The Mihomo document applies the very same gate in
    :mod:`src.aggregator.clash`, so neither twin can publish what the other
    drops, and the Xray/sing-box probes apply its verification half
    (:func:`~src.parsers.base.resolve_verification`) with the same setting.

    ``allow_insecure_tls`` is the operator's
    :data:`~src.parsers.base.ALLOW_INSECURE_TLS_SETTING` value (default
    ``False``). With it on, a link asking to skip verification is published
    with its own flag intact — the raw link already carries it, and dropping
    the flag from a published link would give subscribers a config the probe
    did not use.
    """
    links = [_watermark_link()]
    if not configs:
        return links
    for config in configs:
        link = published_link(config, allow_insecure_tls=allow_insecure_tls)
        if link:
            links.append(link)
    return links


def generate_plain(
    configs: list[Config],
    *,
    allow_insecure_tls: bool = False,
) -> str:
    """Generate plain text subscription (one link per line).

    Prepends a watermark entry with the GitHub repo name as the first line so
    it shows up first in Happ's server list.
    Joins raw_link fields with newline. Filters out configs with empty
    raw_link, configs explicitly marked dead by validation
    (``is_alive is False``) so a failed liveness verdict can never be
    republished, and configs refused by :func:`publish_gate` (an explicit
    certificate-verification bypass, an unprobeable transport or an
    inexpressible TCP header). Configs whose liveness was never checked
    (``is_alive is None``) are still emitted — that is the "validation disabled"
    passthrough. Returns just the watermark for empty input.
    """
    return "\n".join(_plain_links(configs, allow_insecure_tls=allow_insecure_tls))


def generate_base64(
    configs: list[Config],
    *,
    allow_insecure_tls: bool = False,
) -> str:
    """Generate base64-encoded subscription (Happ format).

    Base64-encodes the plain text output (including watermark) and returns
    it as a utf-8 string.
    """
    plain = generate_plain(configs, allow_insecure_tls=allow_insecure_tls)
    return base64.b64encode(plain.encode("utf-8")).decode("utf-8")


def generate_output(
    configs: list[Config],
    fmt: str = "base64",
    *,
    allow_insecure_tls: bool = False,
) -> str:
    """Generate subscription output.

    fmt: "base64" (default, Happ format) or "plain".
    Unknown fmt values fall back to base64.
    Never returns an empty string: the watermark entry is always the
    first line, even when *configs* is empty (the plain form is then
    just the single watermark link; the base64 form is its encoding).
    """
    if fmt == "plain":
        return generate_plain(configs, allow_insecure_tls=allow_insecure_tls)
    # "base64" or any unknown format → base64 (the Happ default).
    return generate_base64(configs, allow_insecure_tls=allow_insecure_tls)


def write_subscription(
    configs: list[Config],
    filepath: str,
    fmt: str = "base64",
    *,
    allow_insecure_tls: bool = False,
) -> int:
    """Write subscription to file. Returns number of configs written.

    Generates output in the specified format and writes it to filepath.
    Creates parent directories if needed.

    A config the pipeline cannot verify is not emitted (see
    :func:`publish_gate`): the HTTP/2 transport and an inexpressible TCP
    header obfuscation are refused, and so is a link that asks to skip
    certificate verification — the raw link still carries the link's own flag,
    so publishing it would hand subscribers a config the pipeline never
    checked. ``allow_insecure_tls`` (the operator's explicit setting) is the
    one way that last case is published, and it is handed to the Mihomo twin
    unchanged.

    The returned count is the number of configs that actually contributed
    a link to the output, i.e. the ones :func:`is_publishable` accepts — the
    same predicate the run summary counts with, so the recorded count and the
    decoded line count :meth:`_validate_base64_output` compares them against
    cannot disagree. Note that membership is decided on the country-stamped
    link, not on the bare ``raw_link``; see :func:`published_link` for why.
    """
    plain_links = _plain_links(configs, allow_insecure_tls=allow_insecure_tls)
    # The watermark is prepended unconditionally and is not a config.
    written = len(plain_links) - 1
    output = (
        "\n".join(plain_links)
        if fmt == "plain"
        else base64.b64encode("\n".join(plain_links).encode("utf-8")).decode("utf-8")
    )

    path = resolve_safe_output_path(filepath)
    if path.parent and not path.parent.exists():
        path.parent.mkdir(parents=True, exist_ok=True)

    # Atomic write — write to temp file then rename. Flush + fsync before the
    # rename so a power loss / kill -9 cannot publish a truncated base64
    # subscription (which would make every config in it unparseable).
    fd, tmp = tempfile.mkstemp(dir=path.parent, suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(output)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, str(path))
    except BaseException:
        # BaseException, not Exception: a KeyboardInterrupt / CancelledError
        # between mkstemp and os.replace is the case the temp file exists for,
        # and `except Exception` stranded the .tmp next to the subscription
        # (and inside the published output directory).
        with contextlib.suppress(Exception):
            os.unlink(tmp)
        raise

    return written
