from __future__ import annotations

from dedupe import deduplicate_findings
from dedupe.config import FUZZY_MATCH_THRESHOLD


def make_finding(**overrides):
    base = {
        "finding_id": "abc123",
        "source_scanner": "nuclei",
        "template_id": "test-template",
        "title": "Missing security headers",
        "description": "The application is missing security headers.",
        "severity_raw": "medium",
        "severity_normalized": "medium",
        "confidence": None,
        "cve_id": None,
        "vuln_ref": None,
        "cwe_id": "CWE-693",
        "cvss_score": 6.5,
        "host": "10.0.0.5",
        "hostname": None,
        "port": 443,
        "protocol": "tcp",
        "url": "https://10.0.0.5",
        "cpe": None,
        "evidence": "Missing X-Frame-Options header.",
        "solution": "Add security headers.",
        "is_exploit": None,
        "first_seen": "2024-01-01T00:00:00Z",
        "raw_ref": "fixture:line1",
    }
    base.update(overrides)
    return base


def test_exact_duplicate_findings_are_merged():
    findings = [
        make_finding(),
        make_finding(raw_ref="fixture:line2", evidence="Missing X-Frame-Options header.", url="https://10.0.0.5/alt"),
    ]

    result = deduplicate_findings(findings)

    assert len(result) == 1
    assert result[0]["finding_id"] == findings[0]["finding_id"]
    assert result[0]["raw_ref"] == findings[0]["raw_ref"]


def test_identical_finding_id_values_are_exact_duplicates():
    findings = [
        make_finding(finding_id="same-id", raw_ref="a"),
        make_finding(finding_id="same-id", raw_ref="b", title="Different title but same id"),
    ]

    result = deduplicate_findings(findings)

    assert len(result) == 1
    assert result[0]["raw_ref"] == "a"


def test_different_findings_remain_separate():
    findings = [
        make_finding(finding_id="id-1", cve_id="CVE-2024-1111", title="SQL injection in login endpoint"),
        make_finding(finding_id="id-2", cve_id="CVE-2024-2222", title="Cross-site scripting in admin portal"),
    ]

    result = deduplicate_findings(findings)

    assert len(result) == 2


def test_fuzzy_duplicate_findings_are_merged():
    findings = [
        make_finding(
            finding_id="fuzzy-1",
            cve_id="CVE-2024-3333",
            title="Missing security headers",
            description="The application is missing HTTP security headers such as X-Frame-Options and Content-Security-Policy.",
            evidence="X-Frame-Options header is absent and CSP header is missing.",
            raw_ref="fixture:line1",
        ),
        make_finding(
            finding_id="fuzzy-2",
            cve_id="CVE-2024-3333",
            title="Security headers are not configured",
            description="HTTP security headers including X-Frame-Options and Content-Security-Policy are not set on the application.",
            evidence="The browser is missing X-Frame-Options and Content-Security-Policy.",
            raw_ref="fixture:line2",
        ),
    ]

    result = deduplicate_findings(findings)

    assert len(result) == 1


def test_different_cves_with_similar_descriptions_remain_separate():
    findings = [
        make_finding(
            finding_id="cve-a",
            cve_id="CVE-2024-1001",
            title="SQL injection in login form",
            description="User input is not sanitized before being sent to the database.",
            evidence="SQL query contains untrusted input.",
        ),
        make_finding(
            finding_id="cve-b",
            cve_id="CVE-2024-2002",
            title="SQL injection in login form",
            description="User input is not sanitized before being sent to the database.",
            evidence="SQL query contains untrusted input.",
        ),
    ]

    result = deduplicate_findings(findings)

    assert len(result) == 2


def test_missing_or_null_description_or_evidence_are_handled():
    findings = [
        make_finding(finding_id="missing-a", title="Missing security headers", description=None, evidence=None),
        make_finding(finding_id="missing-b", title="Missing security headers", description=None, evidence=None),
    ]

    result = deduplicate_findings(findings)

    assert len(result) == 1


def test_empty_input_returns_empty_list():
    assert deduplicate_findings([]) == []


def test_single_finding_is_returned_unmodified():
    finding = make_finding(finding_id="single-id")

    result = deduplicate_findings([finding])

    assert result == [finding]


def test_threshold_behavior_is_configurable():
    low_similarity = make_finding(
        finding_id="threshold-1",
        cve_id=None,
        title="Unpatched web server issue",
        description="A web server issue related to HTTP response headers and policy configuration.",
        evidence="Header configuration looked suspicious.",
    )
    low_similarity_2 = make_finding(
        finding_id="threshold-2",
        cve_id=None,
        title="Server bug affecting header handling",
        description="The server exposes a configuration problem with HTTP response policy handling.",
        evidence="One of the headers looked inconsistent.",
    )

    result_default = deduplicate_findings([low_similarity, low_similarity_2])
    result_custom = deduplicate_findings([low_similarity, low_similarity_2], threshold=0.0)

    assert len(result_default) == 2
    assert len(result_custom) == 1
    assert FUZZY_MATCH_THRESHOLD < 1.0
