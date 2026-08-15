"""Public deduplication interface for normalized findings.

This package is intentionally small and focused: we run exact dedupe first on the
stable `finding_id`, then apply a cautious TF-IDF + cosine fuzzy pass.
"""

from __future__ import annotations

from typing import Any

from dedupe.config import FUZZY_MATCH_THRESHOLD
from dedupe.exact_match import deduplicate_exact_findings
from dedupe.fuzzy_match import deduplicate_fuzzy_findings


def deduplicate_findings(
    findings: list[dict[str, Any]],
    threshold: float | None = None,
) -> list[dict[str, Any]]:
    """Return stable, deduplicated findings while preserving the first representative.

    The public interface accepts a list of normalized finding dictionaries and
    returns a list of normalized finding dictionaries, with the original field set
    preserved for each kept record.
    """
    if not findings:
        return []

    exact = deduplicate_exact_findings(findings)
    effective_threshold = FUZZY_MATCH_THRESHOLD if threshold is None else threshold
    return deduplicate_fuzzy_findings(exact, threshold=effective_threshold)


__all__ = ["deduplicate_findings"]
