"""Fuzzy deduplication based on TF-IDF + cosine similarity.

This module intentionally stays small and explainable: it composes a text string
from the most useful vulnerability fields, calculates cosine similarity with
scikit-learn, and applies a few safety checks to avoid dangerous false merges.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from typing import Any

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

from dedupe.config import FUZZY_MATCH_THRESHOLD, MIN_TITLE_SIMILARITY


def _normalize_text(value: Any) -> str:
    """Convert arbitrary values to a compact lowercase string for matching."""
    if value is None:
        return ""
    text = str(value).strip().lower()
    return re.sub(r"\s+", " ", text)


def build_fuzzy_comparison_text(finding: Mapping[str, Any]) -> str:
    """Assemble a comparison string from the fields most useful for dedupe.

    Title, description, and evidence carry the strongest signal, while the CVE ID
    is included as an identity anchor for known vulnerability records.
    """
    parts = [
        f"cve:{finding.get('cve_id')}" if finding.get("cve_id") else "",
        f"title:{finding.get('title')}" if finding.get("title") else "",
        f"description:{finding.get('description')}" if finding.get("description") else "",
        f"evidence:{finding.get('evidence')}" if finding.get("evidence") else "",
        f"solution:{finding.get('solution')}" if finding.get("solution") else "",
        f"template:{finding.get('template_id')}" if finding.get("template_id") else "",
    ]
    return " ".join(_normalize_text(part) for part in parts if part)


def _tokenize(value: Any) -> set[str]:
    """Return keyword tokens from a string while ignoring punctuation."""
    text = _normalize_text(value)
    if not text:
        return set()
    return {token for token in re.findall(r"[a-z0-9]+", text) if token}


def _title_similarity(left: Mapping[str, Any], right: Mapping[str, Any]) -> float:
    """Measure overlap between two titles, using a simple token similarity score."""
    left_tokens = _tokenize(left.get("title"))
    right_tokens = _tokenize(right.get("title"))
    if not left_tokens and not right_tokens:
        return 0.0
    if not left_tokens or not right_tokens:
        return 0.0

    union = left_tokens | right_tokens
    if not union:
        return 0.0
    overlap = left_tokens & right_tokens
    return len(overlap) / max(len(union), 1)


def _similarity_score(left: Mapping[str, Any], right: Mapping[str, Any]) -> float:
    """Compute a TF-IDF cosine similarity between two findings."""
    left_text = build_fuzzy_comparison_text(left)
    right_text = build_fuzzy_comparison_text(right)
    if not left_text or not right_text:
        return 0.0

    vectorizer = TfidfVectorizer(ngram_range=(1, 3), lowercase=True)
    matrix = vectorizer.fit_transform([left_text, right_text])
    score = cosine_similarity(matrix[0], matrix[1])[0][0]
    return float(score)


def _is_dangerous_merge(left: Mapping[str, Any], right: Mapping[str, Any]) -> bool:
    """Reject fuzzy merges when the CVEs disagree or the issue types are clearly different."""
    left_cve = (left.get("cve_id") or "").strip()
    right_cve = (right.get("cve_id") or "").strip()
    if left_cve and right_cve and left_cve != right_cve:
        return True

    if left.get("template_id") and right.get("template_id"):
        if left.get("template_id") == right.get("template_id"):
            return False

    same_host = left.get("host") == right.get("host")
    same_port = left.get("port") == right.get("port")
    if same_host and same_port:
        return False

    title_score = _title_similarity(left, right)
    if title_score < MIN_TITLE_SIMILARITY:
        return True

    return False


def deduplicate_fuzzy_findings(
    findings: Iterable[Mapping[str, Any]],
    threshold: float = FUZZY_MATCH_THRESHOLD,
) -> list[dict[str, Any]]:
    """Remove fuzzy duplicates while preserving the first representative for each cluster.

    A candidate is merged only if:
      1. the TF-IDF cosine similarity exceeds the configured threshold,
      2. the CVE guard does not reject the pair,
      3. the titles are not clearly different enough to indicate different vulnerabilities.
    """
    retained: list[dict[str, Any]] = []

    for finding in findings:
        candidate = dict(finding)
        match_found = False

        for existing in retained:
            similarity = _similarity_score(candidate, existing)
            if similarity < threshold:
                continue

            if _is_dangerous_merge(candidate, existing):
                continue

            match_found = True
            break

        if not match_found:
            retained.append(candidate)

    return retained


__all__ = ["build_fuzzy_comparison_text", "deduplicate_fuzzy_findings"]
