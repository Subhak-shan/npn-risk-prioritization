"""Parses OpenVAS/Greenbone XML result output into the normalized finding schema.

Handles both the classic `<report><results><result>...` export shape and the flatter
`<get_results_response><result>...` shape returned by the GMP `get_results` command
(our real fixture is the latter) — `root.iter("result")` finds `<result>` elements
either way without caring which ancestor wraps them.

Structural gotcha (README §7): `nvt.tags` is a single pipe-delimited `key=value|...`
string that must be split to recover `summary`/`insight`/`solution`. `qod.value`
(Quality of Detection, 0-100) is used as `confidence` — more precise than ZAP's 1-3 scale.
"""

from __future__ import annotations

import logging
import re
from pathlib import Path
from xml.etree.ElementTree import Element

from ingest.validators import compute_finding_id, parse_xml_file

logger = logging.getLogger(__name__)

SOURCE_SCANNER = "openvas"

# OpenVAS `threat` -> normalized severity (README §7 severity table).
THREAT_SEVERITY = {
    "log": "info",
    "low": "low",
    "medium": "medium",
    "high": "high",
    "critical": "critical",
}

CPE_PATTERN = re.compile(r"cpe:/[^\s]+")


def _parse_tags(tags_text: str | None) -> dict[str, str]:
    """nvt.tags: 'key1=value1|key2=value2|...' — split on '|' first, then on the
    first '=' only, since values (e.g. cvss_base_vector) can themselves contain '='."""
    tags: dict[str, str] = {}
    if not tags_text:
        return tags
    for chunk in tags_text.split("|"):
        if "=" not in chunk:
            continue
        key, _, value = chunk.partition("=")
        tags[key.strip()] = value.strip()
    return tags


def _split_port(port_text: str | None) -> tuple[int | None, str | None]:
    """OpenVAS <port> is like '135/tcp' or 'general/tcp' (no numeric port)."""
    if not port_text or "/" not in port_text:
        return None, None
    number, _, protocol = port_text.partition("/")
    return (int(number) if number.isdigit() else None), (protocol or None)


def _extract_cve(nvt: Element) -> str | None:
    """Richer OpenVAS exports carry <refs><ref type="cve" id="CVE-..."/></refs>;
    our fixture's NVTs have none, so this legitimately returns None (nullable, README §7)."""
    ref = nvt.find(".//ref[@type='cve']")
    return ref.get("id") if ref is not None else None


def _extract_cpe(description: str | None) -> str | None:
    if not description:
        return None
    match = CPE_PATTERN.search(description)
    return match.group(0) if match else None


def _parse_result(result: Element, index: int, source_file: str) -> dict | None:
    host_elem = result.find("host")
    host = (host_elem.text or "").strip() if host_elem is not None and host_elem.text else None
    if not host:
        logger.warning("Skipping openvas result at index %d in %s: missing host", index, source_file)
        return None

    hostname_elem = host_elem.find("hostname") if host_elem is not None else None
    hostname = hostname_elem.text if hostname_elem is not None else None

    port, protocol = _split_port(result.findtext("port"))

    nvt = result.find("nvt")
    oid = nvt.get("oid") if nvt is not None else None
    tags = _parse_tags(nvt.findtext("tags") if nvt is not None else None)

    threat = (result.findtext("threat") or "Log").strip()
    severity_normalized = THREAT_SEVERITY.get(threat.lower(), "info")

    cvss_base = nvt.findtext("cvss_base") if nvt is not None else None
    try:
        cvss_score = float(cvss_base) if cvss_base is not None else None
    except ValueError:
        cvss_score = None

    qod_value = result.findtext("qod/value")
    confidence = int(qod_value) if qod_value and qod_value.isdigit() else None

    description = result.findtext("description")
    solution = tags.get("solution") or (nvt.findtext("solution") if nvt is not None else None) or None
    solution = solution or None  # collapse empty string to null

    return {
        "finding_id": compute_finding_id(SOURCE_SCANNER, oid, host, port, sub_id=result.get("id")),
        "source_scanner": SOURCE_SCANNER,
        "template_id": oid,
        "title": result.findtext("name"),
        "description": description,
        "severity_raw": threat,
        "severity_normalized": severity_normalized,
        "confidence": confidence,
        "cve_id": _extract_cve(nvt) if nvt is not None else None,
        "vuln_ref": None,
        "cwe_id": None,
        "cvss_score": cvss_score,
        "host": host,
        "hostname": hostname,
        "port": port,
        "protocol": protocol,
        "url": None,
        "cpe": _extract_cpe(description),
        "evidence": description,
        "solution": solution,
        "is_exploit": None,
        "first_seen": result.findtext("creation_time"),
        "raw_ref": f"{source_file}:result[{index}]#{result.get('id')}",
    }


def parse(file_path: str | Path) -> list[dict]:
    """Parse an OpenVAS XML result export into a list of normalized findings.

    Raises ScanFileError (via ingest.validators.parse_xml_file) on malformed/oversized/
    unsafe XML — callers should catch this per-file so one bad upload doesn't crash a batch.
    """
    file_path = Path(file_path)
    root = parse_xml_file(file_path)

    findings = []
    for index, result in enumerate(root.iter("result")):
        try:
            finding = _parse_result(result, index, file_path.name)
        except (TypeError, ValueError) as exc:
            logger.warning("Skipping malformed <result> at index %d in %s: %s", index, file_path, exc)
            continue
        if finding is not None:
            findings.append(finding)
    return findings
