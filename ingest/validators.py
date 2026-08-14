"""Shared ingest helpers: XXE-safe XML parsing, file/schema validation, and small
normalization utilities reused by every parser in ingest/parsers/.

Security note (README §10): all scanner output is untrusted input, even "our own" scan
files. XML (ZAP raw report, Nmap, OpenVAS) is parsed exclusively through `defusedxml` —
never `xml.etree.ElementTree`, which resolves external entities by default and is
vulnerable to XXE (billion-laughs, external entity file/SSRF disclosure, etc).
"""

from __future__ import annotations

import hashlib
import json
import logging
from pathlib import Path
from typing import Any
from xml.etree.ElementTree import Element, ParseError

import defusedxml.ElementTree as safe_ET
from defusedxml.common import DefusedXmlException
from jsonschema import Draft202012Validator

logger = logging.getLogger(__name__)

SCHEMA_PATH = Path(__file__).resolve().parent.parent / "schema" / "finding_schema.json"

# Scanner reports are text/XML/JSON — anything past this is treated as suspicious/corrupt
# rather than trusted, so one oversized or malformed file can't take down the pipeline (README §10, §13).
MAX_FILE_SIZE_BYTES = 50 * 1024 * 1024  # 50 MB


class ScanFileError(Exception):
    """Raised when a raw scanner file can't be safely read or parsed. Callers should
    catch this per-file so one bad upload doesn't crash the rest of the batch."""


def _check_file(file_path: Path) -> None:
    if not file_path.is_file():
        raise ScanFileError(f"{file_path} does not exist or is not a file")
    size = file_path.stat().st_size
    if size == 0:
        raise ScanFileError(f"{file_path} is empty")
    if size > MAX_FILE_SIZE_BYTES:
        raise ScanFileError(f"{file_path} ({size} bytes) exceeds max allowed size ({MAX_FILE_SIZE_BYTES} bytes)")


def parse_xml_file(file_path: str | Path) -> Element:
    """Parse an XML scanner report (ZAP/Nmap/OpenVAS) and return the root Element.

    Uses defusedxml exclusively (mandatory per README §10) to reject XXE payloads
    (external entities, DTD retrieval, entity-expansion bombs) instead of resolving them.
    Raises ScanFileError on any oversized, malformed, or unsafe input.
    """
    file_path = Path(file_path)
    _check_file(file_path)
    try:
        tree = safe_ET.parse(str(file_path))
    except ParseError as exc:
        raise ScanFileError(f"Malformed XML in {file_path}: {exc}") from exc
    except DefusedXmlException as exc:
        raise ScanFileError(f"Rejected unsafe XML (XXE attempt) in {file_path}: {exc}") from exc
    return tree.getroot()


def parse_json_file(file_path: str | Path) -> Any:
    """Load a JSON scanner report (ZAP). Raises ScanFileError on oversized/malformed input."""
    file_path = Path(file_path)
    _check_file(file_path)
    try:
        with file_path.open("r", encoding="utf-8") as fh:
            return json.load(fh)
    except json.JSONDecodeError as exc:
        raise ScanFileError(f"Malformed JSON in {file_path}: {exc}") from exc


def parse_jsonl_file(file_path: str | Path) -> list[tuple[int, dict]]:
    """Load a JSONL scanner report (Nuclei: one JSON object per line).

    Returns (line_number, record) pairs — the real 1-based file line, not the record's
    ordinal position — so callers can build an accurate raw_ref pointer even when blank
    or malformed lines were skipped. A single malformed line is logged and skipped
    rather than failing the whole file (README §10, §13).
    """
    file_path = Path(file_path)
    _check_file(file_path)
    records: list[tuple[int, dict]] = []
    with file_path.open("r", encoding="utf-8") as fh:
        for line_num, line in enumerate(fh, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                records.append((line_num, json.loads(line)))
            except json.JSONDecodeError as exc:
                logger.warning("Skipping malformed JSONL line %d in %s: %s", line_num, file_path, exc)
    return records


_validator: Draft202012Validator | None = None


def _get_validator() -> Draft202012Validator:
    global _validator
    if _validator is None:
        with SCHEMA_PATH.open("r", encoding="utf-8") as fh:
            schema = json.load(fh)
        _validator = Draft202012Validator(schema)
    return _validator


def validate_finding(finding: dict) -> list[str]:
    """Validate one normalized finding against schema/finding_schema.json.

    Returns a list of human-readable error strings; empty list means valid.
    """
    return [
        f"{'.'.join(str(p) for p in err.path) or '<root>'}: {err.message}"
        for err in _get_validator().iter_errors(finding)
    ]


def validate_findings(findings: list[dict]) -> list[dict]:
    """Drop any finding that doesn't match the locked schema, logging why.

    Parsers call this as a final safety net so one malformed record can't propagate
    bad data into dedupe/enrich/scoring (README §10).
    """
    valid = []
    for i, finding in enumerate(findings):
        errors = validate_finding(finding)
        if errors:
            logger.warning(
                "Dropping invalid finding at index %d (raw_ref=%s): %s",
                i, finding.get("raw_ref", "?"), "; ".join(errors),
            )
            continue
        valid.append(finding)
    return valid


def compute_finding_id(
    source_scanner: str,
    template_id: str | None,
    host: str | None,
    port: int | None,
    sub_id: str | None = None,
) -> str:
    """finding_id = hash(source_scanner + template_id + host + port), per README §7,
    plus an optional `sub_id` disambiguator.

    `sub_id` exists because the base formula alone collides on real data: a single
    Nuclei template (e.g. http-missing-security-headers) fires once per missing header
    on the same host/port, and a single ZAP alert fires once per instances[] entry on
    the same host/port — both are genuinely distinct findings that would otherwise hash
    to the same id and silently collapse before Member 2's dedup ever runs. Pass the
    scanner's own within-template discriminator (Nuclei: matcher-name; ZAP: instance
    uri; OpenVAS: result id) whenever more than one row can share a template/host/port.
    """
    key = f"{source_scanner}|{template_id}|{host}|{port}|{sub_id}"
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]


def strip_html(html: str | None) -> str | None:
    """Strip HTML tags from ZAP's desc/solution fields, collapsing whitespace.

    Avoids pulling in a full HTML parser dependency for what is just tag-stripping —
    ZAP's desc/solution are simple <p>/<a> wrapped text, not arbitrary markup.
    """
    if not html:
        return None
    from bs4 import BeautifulSoup

    text = BeautifulSoup(html, "html.parser").get_text(separator=" ", strip=True)
    return text or None
