"""Parses Nmap XML output (`nmap -sT -sV --script vulners -oX`) into the normalized
finding schema.

Structural gotcha (README §7 / §16): every *open* port becomes a row, whether or not
it has a `vulners` script match — attack-surface visibility matters to a SOC even
without a CVE. A port with no vulners match gets exactly one info-severity row
(cve_id: null). A port where vulners found one or more matches gets one row *per
match* instead (mirroring ZAP's instances[] explosion), each carrying its own
CVE/vuln_ref and a severity derived from that match's CVSS score.

Security note (README §9): vulners CPE matching can return loosely-related/mismatched
results (e.g. a Node.js advisory against a MySQL CPE) — these are a signal to verify,
not ground truth. We surface them as-is; verification is a downstream/analyst concern.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from pathlib import Path
from xml.etree.ElementTree import Element

from ingest.validators import compute_finding_id, parse_xml_file

logger = logging.getLogger(__name__)

SOURCE_SCANNER = "nmap"


def _cvss_to_severity(cvss: float) -> str:
    """Nmap (derived) column of the README §7 severity table: bucket a vulners CVSS
    base score into the shared 5-point scale. 0.0 (no real severity) reads as info."""
    if cvss <= 0.0:
        return "info"
    if cvss < 4.0:
        return "low"
    if cvss < 7.0:
        return "medium"
    if cvss < 9.0:
        return "high"
    return "critical"


def _scan_timestamp(root: Element) -> str | None:
    start = root.get("start")
    if not start:
        return None
    try:
        return datetime.fromtimestamp(int(start), tz=timezone.utc).isoformat()
    except (ValueError, OSError):
        return None


def _base_finding(host: str, port: int, protocol: str | None, service_name: str, evidence: str | None) -> dict:
    return {
        "source_scanner": SOURCE_SCANNER,
        "title": f"Open port: {service_name} ({port})",
        "host": host,
        "hostname": None,
        "port": port,
        "protocol": protocol,
        "url": None,
        "evidence": evidence,
        "solution": None,
        "vuln_ref": None,
        "cwe_id": None,
    }


def _vulners_matches(script: Element) -> list[dict]:
    """Each vulners CPE match is a nested unnamed <table> of <elem key=...> pairs
    under the outer <table key="cpe:..."> — see the nmap_output.xml fixture."""
    outer_table = script.find("table")
    if outer_table is None:
        return []
    matches = []
    for inner_table in outer_table.findall("table"):
        elems = {elem.get("key"): (elem.text or "") for elem in inner_table.findall("elem")}
        vuln_id = elems.get("id")
        if not vuln_id:
            continue
        try:
            cvss = float(elems.get("cvss", "0.0"))
        except ValueError:
            cvss = 0.0
        matches.append({
            "vuln_id": vuln_id,
            "cvss": cvss,
            "is_exploit": elems.get("is_exploit", "").lower() == "true",
        })
    return matches


def _parse_port(port_elem: Element, host: str, timestamp: str | None, raw_ref_prefix: str) -> list[dict]:
    state = port_elem.find("state")
    if state is None or state.get("state") != "open":
        return []

    portid = int(port_elem.get("portid"))
    protocol = port_elem.get("protocol")
    service = port_elem.find("service")

    service_name = service.get("name") if service is not None else "unknown"
    product = service.get("product", "") if service is not None else ""
    version = service.get("version", "") if service is not None else ""
    evidence = f"{product} {version}".strip() or None
    conf_raw = service.get("conf") if service is not None else None
    confidence = int(conf_raw) if conf_raw is not None else None
    cpe_elem = service.find("cpe") if service is not None else None
    cpe = cpe_elem.text if cpe_elem is not None else None

    base = _base_finding(host, portid, protocol, service_name, evidence)
    base.update({"confidence": confidence, "cpe": cpe, "first_seen": timestamp})

    vulners_script = next(
        (s for s in port_elem.findall("script") if s.get("id") == "vulners"), None
    )
    matches = _vulners_matches(vulners_script) if vulners_script is not None else []

    if not matches:
        finding = dict(base)
        finding.update({
            "template_id": None,
            "severity_raw": "info",
            "severity_normalized": "info",
            "cve_id": None,
            "cvss_score": None,
            "is_exploit": None,
            "raw_ref": f"{raw_ref_prefix}/port[{portid}]",
        })
        finding["finding_id"] = compute_finding_id(SOURCE_SCANNER, None, host, portid)
        return [finding]

    findings = []
    for match_idx, match in enumerate(matches):
        vuln_id = match["vuln_id"]
        is_cve = vuln_id.upper().startswith("CVE-")
        finding = dict(base)
        finding.update({
            "template_id": vuln_id,
            "severity_raw": str(match["cvss"]),
            "severity_normalized": _cvss_to_severity(match["cvss"]),
            "cve_id": vuln_id if is_cve else None,
            "vuln_ref": None if is_cve else vuln_id,
            "cvss_score": match["cvss"],
            "is_exploit": match["is_exploit"],
            "raw_ref": f"{raw_ref_prefix}/port[{portid}]/vulners[{match_idx}]",
        })
        finding["finding_id"] = compute_finding_id(SOURCE_SCANNER, vuln_id, host, portid)
        findings.append(finding)
    return findings


def parse(file_path: str | Path) -> list[dict]:
    """Parse an Nmap XML report into a list of normalized findings.

    Raises ScanFileError (via ingest.validators.parse_xml_file) on malformed/oversized/
    unsafe XML — callers should catch this per-file so one bad upload doesn't crash a batch.
    """
    file_path = Path(file_path)
    root = parse_xml_file(file_path)
    timestamp = _scan_timestamp(root)

    findings = []
    for host_elem in root.findall("host"):
        address = host_elem.find("address")
        if address is None:
            continue
        host = address.get("addr")

        ports_elem = host_elem.find("ports")
        if ports_elem is None:
            continue

        for port_elem in ports_elem.findall("port"):
            try:
                findings.extend(
                    _parse_port(port_elem, host, timestamp, f"{file_path.name}:host[{host}]")
                )
            except (TypeError, ValueError) as exc:
                logger.warning("Skipping malformed <port> in %s host %s: %s", file_path, host, exc)
    return findings
