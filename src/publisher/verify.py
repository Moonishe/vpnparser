"""Check the live branch after a successful Update pipeline run."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
from pathlib import Path, PurePosixPath, PureWindowsPath

from src.publisher.github import GitHubPublisher
from src.scheduler.runner import PipelineRunner
from src.scheduler.settings import load_settings_strict
from src.utils.paths import project_root, resolve_safe_output_path


def _confirmed_files(root: Path, summary_file: str) -> dict[str, str]:
    summary_path = resolve_safe_output_path(summary_file, root, strict=True)
    summary = json.loads(summary_path.read_text(encoding="utf-8-sig"))
    outcome = summary.get("publish") if isinstance(summary, dict) else None
    if (
        not isinstance(outcome, dict)
        or outcome.get("requested") is not True
        or outcome.get("succeeded") is not True
        or outcome.get("failed") is not False
        or outcome.get("failed_paths")
    ):
        msg = "Expected the final summary of a successful publish run"
        raise ValueError(msg)

    withheld = outcome.get("withheld", [])
    if not isinstance(withheld, list) or any(
        not isinstance(path, str) for path in withheld
    ):
        msg = "Invalid withheld path list"
        raise ValueError(msg)
    withheld_paths = set(withheld)
    files: dict[str, str] = {}
    for key in ("published", "unchanged"):
        paths = outcome.get(key)
        if not isinstance(paths, list):
            msg = "Invalid publish path list"
            raise TypeError(msg)
        for path in paths:
            if (
                not isinstance(path, str)
                or not path.lower().startswith("output/")
                or "\\" in path
                or ":" in path
                or PurePosixPath(path).as_posix() != path
                or any(
                    part.endswith((".", " ")) or PureWindowsPath(part).is_reserved()
                    for part in path.split("/")
                )
                or path in withheld_paths
                or outcome.get("no_publish") is True
            ):
                msg = "Invalid publish path"
                raise ValueError(msg)
            if path not in files:
                target = resolve_safe_output_path(path, root, strict=True)
                if not target.is_relative_to(root.resolve() / path.split("/", 1)[0]):
                    msg = "Publish path escapes the output directory"
                    raise ValueError(msg)
                # Use the same text decoding and newline handling as the publisher.
                files[path] = target.read_text(encoding="utf-8")
    return files


async def _verify(root: Path, summary_file: str, settings_file: str) -> int:
    files = _confirmed_files(root, summary_file)
    if not files:
        print("No published or unchanged paths to verify on GitHub.")
        return 0
    settings_path = resolve_safe_output_path(settings_file, root, strict=True)
    settings = load_settings_strict(str(settings_path))
    publisher = settings.get("publisher", {})
    owner, repo = PipelineRunner._publish_owner_repo(publisher)
    branch = publisher.get("branch") or os.environ.get("GITHUB_BRANCH") or "main"
    async with GitHubPublisher(
        os.environ.get("GITHUB_TOKEN", ""), owner, repo, str(branch)
    ) as client:
        mismatches = await client.mismatched_files(files)
    if mismatches:
        print(f"{len(mismatches)} of {len(files)} paths differ on GitHub.")
        for path in mismatches:
            print(f"  {path!r}")
        return 1
    print(f"Verified {len(files)} paths on the GitHub branch.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--summary", default="output/run-summary.json")
    parser.add_argument("--settings", default="config/settings.yaml")
    args = parser.parse_args()
    try:
        return asyncio.run(_verify(project_root(), args.summary, args.settings))
    except Exception as exc:
        print(f"GitHub verification failed ({type(exc).__name__}).")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
