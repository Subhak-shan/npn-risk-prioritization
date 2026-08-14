"""Tests for ingest/parsers/* against real scan output in evaluation/fixtures/raw_scans/
(real Nuclei/ZAP/Nmap/OpenVAS scans against OWASP Juice Shop — README §8/§14).

Every parser is checked against three things: it produces the expected finding count
for its fixture, every output row validates against schema/finding_schema.json, and
the scanner-specific structural gotchas from README §7 actually hold (ZAP's
one-row-per-instance explosion, Nmap logging ports with no vulners match, etc).
"""

from __future__ import annotations

from pathlib import Path

import pytest

from ingest.parsers import nmap_parser, nuclei_parser, openvas_parser, zap_parser
from ingest.validators import ScanFileError, validate_finding

FIXTURES = Path(__file__).resolve().parent.parent.parent / "evaluation" / "fixtures" / "raw_scans"

VALID_SEVERITIES = {"info", "low", "medium", "high", "critical"}
VALID_SCANNERS = {"nuclei", "zap", "nmap", "openvas"}


def assert_all_valid(findings: list[dict]) -> None:
    assert findings, "parser returned no findings"
    for finding in findings:
        errors = validate_finding(finding)
        assert not errors, f"schema violation for {finding.get('raw_ref')}: {errors}"
        assert finding["severity_normalized"] in VALID_SEVERITIES
        assert finding["source_scanner"] in VALID_SCANNERS
        assert finding["finding_id"], "finding_id must never be empty"


class TestNucleiParser:
    def test_parses_real_fixture(self):
        findings = nuclei_parser.parse(FIXTURES / "nuclei_output.jsonl")
        assert len(findings) == 17
        assert_all_valid(findings)

    def test_all_findings_are_info_severity(self):
        # This fixture is a real scan against a modern containerized app (Juice Shop) —
        # all 17 templates that matched are info-severity, per README §7's closing note.
        findings = nuclei_parser.parse(FIXTURES / "nuclei_output.jsonl")
        assert {f["severity_normalized"] for f in findings} == {"info"}

    def test_cvss_derived_from_vector(self):
        findings = nuclei_parser.parse(FIXTURES / "nuclei_output.jsonl")
        swagger = next(f for f in findings if f["template_id"] == "swagger-api")
        assert swagger["cvss_score"] == 0.0

    def test_finding_ids_are_unique(self):
        findings = nuclei_parser.parse(FIXTURES / "nuclei_output.jsonl")
        ids = [f["finding_id"] for f in findings]
        assert len(ids) == len(set(ids))


class TestZapParser:
    def test_parses_real_fixture(self):
        findings = zap_parser.parse(FIXTURES / "zap_output.json")
        assert_all_valid(findings)

    def test_explodes_one_row_per_instance(self):
        # README §7: a ZAP alert with instances[] must become one row per instance,
        # not one row per alert. The CSP alert in the fixture has 2 instances.
        findings = zap_parser.parse(FIXTURES / "zap_output.json")
        csp_rows = [f for f in findings if f["template_id"] == "10038-1"]
        assert len(csp_rows) == 2
        assert {f["url"] for f in csp_rows} == {
            "http://host.docker.internal:3000/ftp/coupons_2013.md.bak",
            "http://host.docker.internal:3000/ftp/encrypt.pyc",
        }

    def test_riskcode_maps_to_normalized_severity(self):
        findings = zap_parser.parse(FIXTURES / "zap_output.json")
        csp_row = next(f for f in findings if f["template_id"] == "10038-1")
        assert csp_row["severity_raw"] == "2"
        assert csp_row["severity_normalized"] == "medium"

    def test_cve_id_is_null_for_zap(self):
        # README §7: ZAP baseline output rarely carries a CVE.
        findings = zap_parser.parse(FIXTURES / "zap_output.json")
        assert all(f["cve_id"] is None for f in findings)

    def test_html_stripped_from_description_and_solution(self):
        findings = zap_parser.parse(FIXTURES / "zap_output.json")
        csp_row = next(f for f in findings if f["template_id"] == "10038-1")
        assert "<p>" not in csp_row["description"]
        assert "<p>" not in csp_row["solution"]

    def test_finding_ids_are_unique_across_instances(self):
        # Regression guard: every instance shares template_id + host + port (same site),
        # so finding_id must incorporate the instance uri or every multi-instance alert
        # collapses to one id (see compute_finding_id's sub_id parameter).
        findings = zap_parser.parse(FIXTURES / "zap_output.json")
        ids = [f["finding_id"] for f in findings]
        assert len(ids) == len(set(ids))


class TestNmapParser:
    def test_parses_real_fixture(self):
        findings = nmap_parser.parse(FIXTURES / "nmap_output.xml")
        assert len(findings) == 4
        assert_all_valid(findings)

    def test_open_port_without_vulners_match_is_info_severity(self):
        # README §7/§16: a port with no vulners match still gets logged, info-severity, cve_id null.
        findings = nmap_parser.parse(FIXTURES / "nmap_output.xml")
        rpc_port = next(f for f in findings if f["port"] == 135)
        assert rpc_port["severity_normalized"] == "info"
        assert rpc_port["cve_id"] is None
        assert rpc_port["title"] == "Open port: msrpc (135)"

    def test_vulners_match_produces_vuln_ref_not_cve(self):
        # README §9: vulners CPE matching can return loosely-related results (a Node.js
        # advisory against a MySQL CPE, exactly what this fixture contains on port 3306).
        findings = nmap_parser.parse(FIXTURES / "nmap_output.xml")
        mysql_port = next(f for f in findings if f["port"] == 3306)
        assert mysql_port["vuln_ref"] == "NODEJS:602"
        assert mysql_port["cve_id"] is None


class TestOpenvasParser:
    def test_parses_real_fixture(self):
        findings = openvas_parser.parse(FIXTURES / "openvas_output.xml")
        assert len(findings) == 10
        assert_all_valid(findings)

    def test_tags_pipe_delimited_string_is_parsed(self):
        # README §7: nvt.tags is a single pipe-delimited key=value string that must be split.
        findings = openvas_parser.parse(FIXTURES / "openvas_output.xml")
        rpc_result = next(f for f in findings if f["port"] == 135)
        assert rpc_result["solution"] == "Filter incoming traffic to this port."

    def test_qod_used_as_confidence(self):
        findings = openvas_parser.parse(FIXTURES / "openvas_output.xml")
        assert all(f["confidence"] == 80 for f in findings)

    def test_cpe_extracted_from_description(self):
        findings = openvas_parser.parse(FIXTURES / "openvas_output.xml")
        mysql_result = next(f for f in findings if f["port"] == 3306)
        assert mysql_result["cpe"] == "cpe:/a:oracle:mysql:8.0.45"

    def test_hostname_populated_unlike_other_scanners(self):
        # README §7: hostname is only populated by OpenVAS (host.hostname).
        findings = openvas_parser.parse(FIXTURES / "openvas_output.xml")
        assert all(f["hostname"] == "host.docker.internal" for f in findings)


class TestGracefulDegradation:
    """README §10/§13: one bad/malformed scanner file must not crash the pipeline."""

    def test_malformed_xml_raises_scan_file_error(self, tmp_path):
        bad_file = tmp_path / "broken.xml"
        bad_file.write_text("<nmaprun><host>not closed", encoding="utf-8")
        with pytest.raises(ScanFileError):
            nmap_parser.parse(bad_file)

    def test_xxe_external_entity_payload_is_rejected(self, tmp_path):
        # README §10: treat all XML as untrusted, even "our own" scan output. This is
        # the classic XXE probe (external entity pointing at a local file) — defusedxml
        # must reject it outright rather than resolving the entity.
        xxe_file = tmp_path / "xxe.xml"
        xxe_file.write_text(
            '<?xml version="1.0"?>\n'
            '<!DOCTYPE nmaprun [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>\n'
            "<nmaprun>&xxe;</nmaprun>",
            encoding="utf-8",
        )
        with pytest.raises(ScanFileError):
            nmap_parser.parse(xxe_file)

    def test_empty_file_raises_scan_file_error(self, tmp_path):
        empty_file = tmp_path / "empty.xml"
        empty_file.write_text("", encoding="utf-8")
        with pytest.raises(ScanFileError):
            openvas_parser.parse(empty_file)

    def test_malformed_json_raises_scan_file_error(self, tmp_path):
        bad_file = tmp_path / "broken.json"
        bad_file.write_text("{not valid json", encoding="utf-8")
        with pytest.raises(ScanFileError):
            zap_parser.parse(bad_file)

    def test_jsonl_skips_one_bad_line_not_whole_file(self, tmp_path):
        jsonl_file = tmp_path / "mixed.jsonl"
        good_line = (
            '{"template-id":"t1","host":"127.0.0.1","port":"80",'
            '"info":{"name":"Test","severity":"info"},"matched-at":"http://127.0.0.1/"}'
        )
        jsonl_file.write_text(f"{good_line}\n{{this is not json\n{good_line}\n", encoding="utf-8")
        findings = nuclei_parser.parse(jsonl_file)
        assert len(findings) == 2
