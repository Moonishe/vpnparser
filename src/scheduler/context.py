"""Pipeline context and state objects.

These dataclasses carry the shared, mutable state between stages without
polluting the orchestrator.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from src.parsers.base import Config
from src.scheduler.settings import Settings


@dataclass
class PipelineContext:
    """Dependencies and shared bookkeeping for the whole pipeline run."""

    settings: Settings
    github_token: str | None
    sources_path: str
    settings_path: str | None = None
    liveness_stats: dict[str, Any] = field(default_factory=dict)
    output_stats: dict[str, Any] = field(default_factory=dict)
    #: Fetch outcome per run: totals plus the error of every failed source.
    source_stats: dict[str, Any] = field(default_factory=dict)
    #: Certificate-verification / transport policy outcome of this run
    #: (see :func:`src.parsers.base.tls_policy_report`). Recorded by the write
    #: stage over the pool it publishes and copied into the run summary, so
    #: "how many configs were withheld or published with a verification
    #: bypass" is a number an operator can read, not a log line to grep.
    tls_policy: dict[str, Any] = field(default_factory=dict)
    health_history: dict[str, Any] | None = None
    proxy_health_history: Any = None
    proxy_health_file: str | None = None


@dataclass
class PipelineState:
    """Mutable state passed from stage to stage."""

    sources: list[Any] = field(default_factory=list)
    parsed: dict[str, list[Config]] = field(default_factory=dict)
    preprocessed: dict[str, list[Config]] = field(default_factory=dict)
    validated: dict[str, list[Config]] = field(default_factory=dict)
    aggregated: list[Config] = field(default_factory=list)
    output_files: list[str] = field(default_factory=list)
