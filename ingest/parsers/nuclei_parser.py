"""Parses Nuclei JSONL output (`nuclei -jsonl`) into the normalized finding schema.

Nuclei is the simplest of the four formats to parse: one flat JSON object per line,
no nested instances to explode (contrast with ZAP) and severity is already reported
on our 5-point scale (README §7).
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

from cvss import CVSS3
from cvss.exceptions import CVSS3MalformedError

from ingest.validators import compute_finding_id, parse_jsonl_file

logger = logging.getLogger(__name__)

SOURCE_SCANNER = "nuclei"

# Nuclei's info.severity is already on our normalized scale; this just guards against
# an unrecognized/missing value rather than remapping anything.
VALID_SEVERITIES = {"info", "low", "medium", "high", "critical"}


def _cvss_score_from_vector(vector: str | None) -> float | None:
    """Derive a base score from classification.cvss-metrics (a CVSS3.x vector string)."""
    if not vector:
        return None
    try:
        return float(CVSS3(vector).base_score)
    except CVSS3MalformedError as exc:
        logger.warning("Could not parse CVSS vector %r: %s", vector, exc)
        return None


def _format_cwe(cwe_ids: Any) -> str | None:
    """classification.cwe-id is a list like ["cwe-200"] -> "CWE-200", or None."""
    if not cwe_ids:
        return None
    if isinstance(cwe_ids, str):
        cwe_ids = [cwe_ids]
    return ",".join(c.upper() for c in cwe_ids)


def _parse_record(record: dict, line_num: int, source_file: str) -> dict | None:
    info = record.get("info", {})
    classification = info.get("classification") or {}

    template_id = record.get("template-id")
    host = record.get("host")
    port_raw = record.get("port")
    port = int(port_raw) if port_raw not in (None, "") else None

    if not template_id or not host:
        logger.warning("Skipping nuclei record at line %d: missing template-id or host", line_num)
        return None

    severity_raw = (info.get("severity") or "info").lower()
    severity_normalized = severity_raw if severity_raw in VALID_SEVERITIES else "info"

    cve_id = classification.get("cve-id")
    if isinstance(cve_id, list):
        cve_id = cve_id[0] if cve_id else None

    extracted = record.get("extracted-results")
    evidence = ", ".join(extracted) if isinstance(extracted, list) and extracted else None

    return {
        "finding_id": compute_finding_id(
            SOURCE_SCANNER, template_id, host, port, sub_id=record.get("matcher-name")
        ),
        "source_scanner": SOURCE_SCANNER,
        "template_id": template_id,
        "title": info.get("name", template_id),
        "description": info.get("description"),
        "severity_raw": severity_raw,
        "severity_normalized": severity_normalized,
        "confidence": None,
        "cve_id": cve_id,
        "vuln_ref": None,
        "cwe_id": _format_cwe(classification.get("cwe-id")),
        "cvss_score": _cvss_score_from_vector(classification.get("cvss-metrics")),
        "host": host,
        "hostname": None,
        "port": port,
        "protocol": None,
        "url": record.get("matched-at") or record.get("url"),
        "cpe": None,
        "evidence": evidence,
        "solution": None,
        "is_exploit": None,
        "first_seen": record.get("timestamp"),
        "raw_ref": f"{source_file}:line{line_num}",
    }


def parse(file_path: str | Path) -> list[dict]:
    """Parse a Nuclei JSONL file into a list of normalized findings.

    A malformed line is skipped (logged) rather than failing the whole file — see
    parse_jsonl_file in ingest/validators.py.
    """
    file_path = Path(file_path)
    findings = []
    for line_num, record in parse_jsonl_file(file_path):
        finding = _parse_record(record, line_num, file_path.name)
        if finding is not None:
            findings.append(finding)
    return findings
