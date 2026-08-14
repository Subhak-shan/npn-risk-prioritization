"""Parses OWASP ZAP JSON report output into the normalized finding schema.

Structural gotcha (README §7): a ZAP `alert` object represents one vulnerability
*type* and carries an `instances[]` array of every URL it was found at. We explode
each instance into its own normalized row rather than one row per alert, since
dedupe/scoring operate per-URL, not per-vulnerability-class.
"""

from __future__ import annotations

import logging
from pathlib import Path
from urllib.parse import urlsplit

from ingest.validators import compute_finding_id, parse_json_file, strip_html

logger = logging.getLogger(__name__)

SOURCE_SCANNER = "zap"

# ZAP riskcode -> normalized severity (README §7 severity table). ZAP has no "critical".
RISKCODE_SEVERITY = {
    "0": "info",
    "1": "low",
    "2": "medium",
    "3": "high",
}

DEFAULT_PORTS = {"http": 80, "https": 443}


def _split_host_port(uri: str) -> tuple[str | None, int | None]:
    parts = urlsplit(uri)
    host = parts.hostname
    port = parts.port or DEFAULT_PORTS.get(parts.scheme)
    return host, port


def _parse_alert(alert: dict, site_name: str, created: str | None, site_idx: int, alert_idx: int) -> list[dict]:
    # ZAP's pluginid is coarser than it looks: real output has a single pluginid (e.g. 90004)
    # shared by genuinely distinct alerts (Cross-Origin-Embedder-Policy vs -Opener-Policy),
    # distinguished only by alertRef ("90004-2" vs "90004-3"). alertRef is the correct
    # per-vulnerability-type identifier; pluginid alone would conflate different findings.
    template_id = alert.get("alertRef") or alert.get("pluginid")
    riskcode = str(alert.get("riskcode", "0"))
    severity_normalized = RISKCODE_SEVERITY.get(riskcode, "info")

    cweid = alert.get("cweid")
    cwe_id = f"CWE-{cweid}" if cweid and cweid != "-1" else None

    confidence_raw = alert.get("confidence")
    confidence = int(confidence_raw) if confidence_raw not in (None, "") else None

    description = strip_html(alert.get("desc"))
    solution = strip_html(alert.get("solution"))
    title = alert.get("name") or alert.get("alert")

    instances = alert.get("instances") or []
    findings = []
    for instance_idx, instance in enumerate(instances):
        uri = instance.get("uri") or site_name
        host, port = _split_host_port(uri)

        # Even uri isn't always a safe disambiguator: "Timestamp Disclosure" fires 5
        # instances against the same file (styles.css), one per distinct embedded
        # timestamp. ZAP's own per-instance `id` is already unique across the whole
        # site, so use that instead of re-deriving one.
        findings.append({
            "finding_id": compute_finding_id(
                SOURCE_SCANNER, template_id, host, port, sub_id=instance.get("id")
            ),
            "source_scanner": SOURCE_SCANNER,
            "template_id": template_id,
            "title": title,
            "description": description,
            "severity_raw": riskcode,
            "severity_normalized": severity_normalized,
            "confidence": confidence,
            "cve_id": None,
            "vuln_ref": None,
            "cwe_id": cwe_id,
            "cvss_score": None,
            "host": host,
            "hostname": None,
            "port": port,
            "protocol": None,
            "url": uri,
            "cpe": None,
            "evidence": instance.get("evidence") or None,
            "solution": solution,
            "is_exploit": None,
            "first_seen": created,
            "raw_ref": f"zap_output.json:site[{site_idx}].alerts[{alert_idx}].instances[{instance_idx}]",
        })
    return findings


def parse(file_path: str | Path) -> list[dict]:
    """Parse a ZAP JSON report into a list of normalized findings, one row per instance."""
    data = parse_json_file(file_path)
    created = data.get("created")

    findings = []
    for site_idx, site in enumerate(data.get("site", [])):
        site_name = site.get("@name", "")
        for alert_idx, alert in enumerate(site.get("alerts", [])):
            findings.extend(_parse_alert(alert, site_name, created, site_idx, alert_idx))
    return findings
