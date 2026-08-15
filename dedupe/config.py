"""Configuration for the deduplication engine.

Keep the fuzzy similarity threshold in one place so it can be tuned without
scattering magic numbers through the implementation.
"""

from __future__ import annotations

FUZZY_MATCH_THRESHOLD: float = 0.30
MIN_TITLE_SIMILARITY: float = 0.10

__all__ = ["FUZZY_MATCH_THRESHOLD", "MIN_TITLE_SIMILARITY"]
