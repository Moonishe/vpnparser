"""Helpers for deriving the GitHub repository identity used in outputs."""

from __future__ import annotations

import os
import subprocess
from functools import lru_cache
from pathlib import Path

from src.utils.paths import project_root

DEFAULT_REPO_SLUG = "Moonishe/vpnparser"


def _valid_slug(slug: str) -> bool:
    """owner/repo charset guard (no newlines/spaces, no traversal)."""
    import re

    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", slug):
        return False
    owner, _, repo = slug.partition("/")
    return owner not in {"", ".", ".."} and repo not in {"", ".", ".."}


def _settings_publish_target() -> str | None:
    """``publisher.owner``/``publisher.repo`` from settings.yaml, as a slug.

    The publisher resolves its target from these keys first
    (:meth:`src.scheduler.runner.PipelineRunner._publish_owner_repo`), but this
    module only looked at env and the git remote. A deployment configured
    entirely through settings therefore published to one repository and
    advertised the default ``Moonishe/vpnparser`` in the watermark and in every
    Telegram link — the subscriber was pointed at a repository the run never
    wrote to. Best effort: any read or parse failure means "no opinion here",
    and the env/git/default chain below still decides.
    """
    try:
        import yaml

        from src.utils.paths import project_root as _root

        path = _root("pyproject.toml") / "config" / "settings.yaml"
        with open(path, encoding="utf-8-sig") as handle:
            loaded = yaml.safe_load(handle)
    except Exception:
        return None
    if not isinstance(loaded, dict):
        return None
    publisher = loaded.get("publisher")
    if not isinstance(publisher, dict):
        return None
    owner = str(publisher.get("owner") or "").strip().strip("/")
    repo = str(publisher.get("repo") or "").strip().strip("/")
    if not owner or not repo:
        return None
    slug = f"{owner}/{repo}"
    return slug if _valid_slug(slug) else None


def github_repo_slug(default: str = DEFAULT_REPO_SLUG) -> str:
    """Return owner/repo from env, GitHub Actions, settings, git, or default.

    Order matters: the env pair is what CI sets for the repository being
    published, so it outranks a settings file that may predate a fork. Settings
    come next because they are what the PUBLISHER reads — leaving them out made
    the advertised repository disagree with the written one.
    """
    owner = (os.environ.get("GITHUB_OWNER") or "").strip().strip("/")
    repo = (os.environ.get("GITHUB_REPO") or "").strip().strip("/")
    if owner and repo:
        slug = f"{owner}/{repo}"
        if _valid_slug(slug):
            return slug

    repository = (os.environ.get("GITHUB_REPOSITORY") or "").strip().strip("/")
    if "/" in repository and _valid_slug(repository):
        return repository

    configured = _settings_publish_target()
    if configured:
        return configured

    return _git_origin_slug() or default


def _valid_branch(branch: str) -> bool:
    """Branch charset guard: safe for raw URLs, no traversal.

    The charset is the set git actually allows in a ref minus what a URL path
    cannot carry unescaped: ``+``, ``@`` and non-ASCII are all legal git branch
    characters and now pass (they are percent-encoded by the caller, which
    already quotes the branch), while the traversal and URL-structure cases
    below still fail. A branch outside the set is skipped by
    :func:`github_branch`, not silently replaced by ``main``.
    """
    import re

    if branch in ("", ".", ".."):
        return False
    if len(branch) > 200:
        return False
    if not re.fullmatch(r"[^\x00-\x1f\x7f \"'`\\^~:?*\[\]#%&{}$|;<>]{1,200}", branch):
        return False
    if ".." in branch:
        return False
    if branch.startswith("/") or branch.endswith("/") or "//" in branch:
        return False
    return all(part not in {".", ".."} for part in branch.split("/"))


def github_branch(default: str = "main") -> str:
    """Return the branch name for raw GitHub links.

    Candidates are validated ONE AT A TIME. Choosing the first non-empty value
    and validating only that discarded the whole chain over a single bad entry:
    an invalid ``GITHUB_BRANCH`` masked a perfectly good ``GITHUB_REF_NAME``
    (and the raw URLs then pointed at ``default``, a branch the run may never
    have written). Each candidate is stripped and checked before it is used,
    and the documented default is the last resort.
    """
    candidates = (
        os.environ.get("GITHUB_BRANCH"),
        os.environ.get("GITHUB_REF_NAME"),
        _branch_from_github_ref(),
        default,
    )
    for candidate in candidates:
        branch = (candidate or "").strip()
        if branch and _valid_branch(branch):
            return branch
        # An EMPTY candidate contributes nothing; an INVALID one is skipped
        # rather than ending the search.
    return default


def _branch_from_github_ref() -> str | None:
    ref = (os.environ.get("GITHUB_REF") or "").strip()
    prefix = "refs/heads/"
    if ref.startswith(prefix):
        return ref[len(prefix) :]
    return None


@lru_cache(maxsize=8)
def _git_origin_slug_cached(repo_root: str) -> str | None:
    try:
        proc = subprocess.run(
            ["git", "remote", "get-url", "origin"],
            cwd=Path(repo_root),
            check=False,
            capture_output=True,
            text=True,
            timeout=2,
        )
    except Exception:
        return None

    if proc.returncode != 0:
        return None
    return _slug_from_remote_url(proc.stdout.strip())


def _git_origin_slug() -> str | None:
    result = _git_origin_slug_cached(str(project_root()))
    if result is None:
        _git_origin_slug_cached.cache_clear()
    return result


_git_origin_slug.cache_clear = _git_origin_slug_cached.cache_clear  # type: ignore[attr-defined] # reason: tests call cache_clear()


def _slug_from_remote_url(url: str) -> str | None:
    from urllib.parse import urlsplit

    cleaned = url.strip()
    # A remote may be spelled with a trailing slash (".../repo.git/"): the
    # old ``removesuffix(".git")`` only fired at end-of-string and the slug
    # came back as "owner/repo.git", which went into raw URLs (404) and into
    # the watermark's display name.
    cleaned = cleaned.rstrip("/")
    cleaned = cleaned.removesuffix(".git")

    # Exact-host match only: "evilgithub.com/owner/repo" contains the
    # substring "github.com/" but must not be accepted as our slug.
    tail: str | None = None
    if cleaned.startswith("git@"):
        # scp-style git@github.com:owner/repo
        host_part, _, path_part = cleaned[4:].partition(":")
        if host_part.lower() == "github.com":
            tail = path_part
        else:
            return None
    else:
        try:
            host = (urlsplit(cleaned).hostname or "").lower()
        except ValueError:
            return None
        if host != "github.com":
            return None
        # hostname lowercases, but the URL may spell the host "GitHub.com":
        # a case-sensitive split("github.com") would then miss and raise
        # IndexError, crashing every caller. Locate the host
        # case-insensitively instead.
        marker = cleaned.lower().find("github.com")
        if marker == -1:
            return None
        tail = cleaned[marker + len("github.com") :].lstrip("/:")

    if not tail:
        return None
    if cleaned.startswith("git@"):
        # scp-style: tail is already "owner/repo" (query-free by syntax).
        parts = tail.strip("/").split("/")
    else:
        # HTTP: urlsplit.path drops query/fragment so "?a=b/c" cannot fake
        # a second segment. ".git" was already stripped from the full URL
        # above only when it terminated the string, so "repo.git?x=1" keeps
        # the suffix (pinned by tests).
        try:
            path_only = urlsplit(cleaned).path
        except ValueError:
            return None
        parts = path_only.strip("/").split("/")
    if len(parts) < 2:
        return None
    owner = parts[0].strip()
    # scp-style is host:path; an ssh:// URL is host:PORT/path — port 22
    # used to surface here as the "owner" of "22/repo".
    if owner.isdigit():
        return None
    repo = parts[1].strip()
    # ".git" can also survive on a path segment (an ssh URL whose remote is
    # ".../repo.git" reaches here through the scp branch, which never applied
    # removesuffix to it).
    repo = repo.removesuffix(".git")
    if not owner or not repo:
        return None
    slug = f"{owner}/{repo}"
    return slug if _valid_slug(slug) else None
