"""Environment loading helpers."""

from __future__ import annotations

import logging
from pathlib import Path

from src.utils.paths import project_root

logger = logging.getLogger(__name__)


def _dotenv_path() -> Path:
    """Location of the optional .env file (project root)."""
    return project_root() / ".env"


def load_dotenv_if_available() -> bool:
    """Load a local .env file when python-dotenv is installed.

    Returns True when dotenv support was available, False otherwise. Missing
    .env files are fine; python-dotenv treats them as a no-op.
    """
    try:
        from dotenv import load_dotenv
    except ImportError:
        logger.debug("python-dotenv is not installed; skipping .env load.")
        return False

    dotenv_path = _dotenv_path()
    if dotenv_path.exists():
        try:
            load_dotenv(dotenv_path)
        except TypeError:
            # Test doubles stub load_dotenv() with no parameters.
            load_dotenv()
        except (OSError, UnicodeError, ValueError) as exc:
            # An unreadable .env (permissions, a lock, bad encoding) used to
            # escape before the CLI installed its error handling, so the
            # process died with a bare traceback instead of a configuration
            # error.
            logger.warning("Could not read %s: %s", dotenv_path, exc)
    return True
