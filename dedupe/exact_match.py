"""Exact deduplication helpers.

The normalized schema already defines a stable `finding_id` for exact duplicates.
This module keeps the first representative and drops every later record with the
same `finding_id`.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any


def deduplicate_exact_findings(findings: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Return only the first occurrence for every `finding_id`.

    The output preserves the original finding dictionary as-is; the dedupe step
    only chooses which records to keep.
    """
    retained: list[dict[str, Any]] = []
    seen: set[str] = set()

    for finding in findings:
        finding_id = finding.get("finding_id")
        if not finding_id:
            retained.append(dict(finding))
            continue

        if finding_id in seen:
            continue

        seen.add(str(finding_id))
        retained.append(dict(finding))

    return retained


__all__ = ["deduplicate_exact_findings"]
