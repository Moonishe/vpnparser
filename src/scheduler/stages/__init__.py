"""Pipeline stage package."""

from src.scheduler.stages.aggregate import Aggregator
from src.scheduler.stages.base import PipelineStage
from src.scheduler.stages.fetch import SourceFetcher
from src.scheduler.stages.filter import (
    CountryFilter,
    DedupFilter,
    GarbageFilter,
    PreprocessFilter,
)
from src.scheduler.stages.liveness import LivenessValidator
from src.scheduler.stages.liveness_pool import LivenessPoolMixin
from src.scheduler.stages.liveness_stages import LivenessStagesMixin
from src.scheduler.stages.parse import LinkParser
from src.scheduler.stages.quality import QualityFilter
from src.scheduler.stages.write import OutputWriter

# The liveness classes and QualityFilter used to be missing here even though
# every other stage in the package is exported, so
# ``from src.scheduler.stages import QualityFilter`` failed while its siblings
# imported fine.
__all__ = [
    "Aggregator",
    "CountryFilter",
    "DedupFilter",
    "GarbageFilter",
    "LinkParser",
    "LivenessPoolMixin",
    "LivenessStagesMixin",
    "LivenessValidator",
    "OutputWriter",
    "PipelineStage",
    "PreprocessFilter",
    "QualityFilter",
    "SourceFetcher",
]
