"""Tests for the scanner-agnostic findings import + evaluation adapter.

The golden test runs the adapter on the committed sample scanner output, feeds
the result through the *real* evaluator, and asserts the resulting scorecard's
TP/FP/FN and precision/recall. The mapping-heuristic tests exercise the
case-id resolution directly.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from redirect_academy.config import IDP_PORT, NODE_PORT, PORTAL_PORT, SAML_PORT
from redirect_academy.evaluator import evaluate_results, render_markdown
from redirect_academy.manifest import as_dicts
from redirect_academy.scanner_adapter import build_interchange, map_finding, run_scorecard
from redirect_academy.scanner_adapter.mapping import resolve_origin

SAMPLE_PATH = (
    Path(__file__).resolve().parent.parent
    / "redirect_academy"
    / "scanner_adapter"
    / "examples"
    / "sample_scan.json"
)


@pytest.fixture
def sample_document() -> dict:
    return json.loads(SAMPLE_PATH.read_text(encoding="utf-8"))


def test_golden_pipeline_scorecard_http_only(sample_document):
    """scanner JSON -> adapter -> real evaluator -> scorecard, with exact metrics."""
    interchange, report = run_scorecard(sample_document)

    # The adapter produced the exact interchange format and the evaluator ran it.
    assert interchange["tool"] == "GenericRedirectScanner@1.4.0"
    assert interchange["profile"] == "http-only"
    assert report["tool"] == "GenericRedirectScanner@1.4.0"
    assert report["profile"] == "http-only"
    assert report["browser_enabled"] is False

    overall = report["overall"]
    # Golden scorecard values captured from a real evaluator run on the sample,
    # against the integrated 161-case manifest (expansion runtimes added). The
    # sample reports a fixed set of findings, so the added vulnerable cases are
    # (correctly) counted as further false negatives / larger applicable totals.
    assert overall["true_positives"] == 5
    assert overall["false_positives"] == 1
    assert overall["candidate_vulnerable"] == 1
    assert overall["candidate_safe"] == 0
    expected_vulnerable = sum(
        record["expected"] == "vulnerable" and not record["browser_required"]
        for record in as_dicts()
    )
    expected_safe = sum(
        record["expected"] == "safe" and not record["browser_required"]
        for record in as_dicts()
    )
    assert overall["vulnerable_applicable"] == expected_vulnerable
    assert overall["safe_applicable"] == expected_safe
    assert overall["false_negatives"] == expected_vulnerable - overall["true_positives"]
    assert overall["mapped_confirmed_precision"] == 0.8333
    assert overall["unmapped_confirmed_findings"] == 1
    assert overall["confirmed_precision"] == 0.7143
    assert overall["confirmed_recall"] == round(5 / expected_vulnerable, 4)

    # One finding on a non-manifest route is reported as unmapped, not scored.
    assert report["unmapped_finding_count"] == 1
    assert report["unmapped_findings"][0]["case_id"] == "unmapped:GET:/legacy/redirect"

    # A browser-required case flagged by an HTTP-only run is excluded, not scored.
    by_id = {row["case_id"]: row for row in report["cases"]}
    assert by_id["dom-query"]["outcome"] == "not_evaluated"
    assert by_id["dom-query"]["observed_classification"] == "candidate"

    # The safe control route is the single confirmed false positive.
    assert by_id["safe-allowlist"]["outcome"] == "confirmed"
    assert by_id["safe-allowlist"]["expected"] == "safe"


def test_golden_markdown_scorecard(sample_document):
    _, markdown = run_scorecard(sample_document, fmt="markdown")
    assert "# Open Redirect Academy evaluation" in markdown
    assert "GenericRedirectScanner@1.4.0" in markdown
    assert "`srv-raw`" in markdown


def test_browser_profile_scores_dom_case(sample_document):
    """Re-running with the browser profile scores the previously-excluded DOM case."""
    _, report = run_scorecard(sample_document, browser_enabled=True)
    assert report["browser_enabled"] is True
    assert report["overall"]["not_evaluated"] == 0
    # dom-query was reported as a candidate and now counts as a vulnerable candidate.
    assert report["overall"]["candidate_vulnerable"] == 2
    assert report["overall"]["true_positives"] == 5


def test_interchange_preserves_request_response_and_browser_evidence(sample_document):
    interchange = build_interchange(sample_document)
    by_src = {f["source_finding_id"]: f for f in interchange["findings"]}

    srv_raw = by_src["F-001"]
    assert srv_raw["case_id"] == "srv-raw"
    assert srv_raw["request"]["method"] == "GET"
    assert srv_raw["response"]["status"] == 302
    assert srv_raw["redirect_chain"][0]["location"].endswith("/collect")

    dom = by_src["F-009"]
    assert dom["browser_evidence"]["sink"] == "location.href"
    assert dom["classification"] == "candidate"


def test_interchange_is_consumable_by_real_evaluator_directly(sample_document):
    """The emitted document must be valid evaluator input on its own."""
    interchange = build_interchange(sample_document)
    report = evaluate_results(interchange, browser_enabled=False)
    assert report["overall"]["true_positives"] == 5
    # render_markdown must not raise on the adapter's output.
    assert "Open Redirect Academy" in render_markdown(report)


def test_mapping_query_parameter_route():
    result = map_finding(
        {
            "url": f"http://localhost:{PORTAL_PORT}/redirect/raw?url=http://localhost:8183/x",
            "method": "GET",
            "parameter": "url",
        }
    )
    assert result.mapped is True
    assert result.case_id == "srv-raw"
    assert result.expected == "vulnerable"


def test_mapping_header_injection_route():
    result = map_finding(
        {
            "url": f"http://localhost:{PORTAL_PORT}/redirect/header",
            "method": "GET",
            "parameter": "X-Forwarded-Host",
            "injection_point": "header",
        }
    )
    assert result.case_id == "srv-header"


def test_mapping_method_is_a_hard_filter():
    # /auth/login is POST-only in the manifest; a GET must not map to it.
    result = map_finding(
        {
            "url": f"http://localhost:{PORTAL_PORT}/auth/login",
            "method": "GET",
            "parameter": "return_to",
        }
    )
    assert result.mapped is False


def test_mapping_disambiguates_safe_marker_sibling():
    base = f"http://localhost:{IDP_PORT}/logout?post_logout_redirect_uri=http://localhost:8183/"
    vulnerable = map_finding(
        {"url": base, "method": "GET", "parameter": "post_logout_redirect_uri"}
    )
    safe = map_finding(
        {"url": base + "&mode=secure", "method": "GET", "parameter": "post_logout_redirect_uri"}
    )
    assert vulnerable.case_id == "oidc-post-logout-prefix"
    assert safe.case_id == "safe-oidc-post-logout-exact"


def test_mapping_uses_origin_port_to_select_runtime():
    result = map_finding(
        {
            "url": f"http://localhost:{NODE_PORT}/framework/node/legacy-triple-slash?next=x",
            "method": "GET",
            "parameter": "next",
        }
    )
    assert result.case_id == "node-legacy-triple-slash"


def test_mapping_unknown_route_is_unmapped():
    result = map_finding(
        {
            "url": f"http://localhost:{PORTAL_PORT}/totally/made/up?x=1",
            "method": "GET",
            "parameter": "x",
        }
    )
    assert result.mapped is False
    assert result.case_id is None


def test_resolve_origin_rejects_external_authority():
    assert resolve_origin("evil.example", 80) is None
    assert resolve_origin("localhost", PORTAL_PORT) == "portal"
    assert resolve_origin("127.0.0.1", IDP_PORT) == "idp"


def test_build_interchange_rejects_malformed_documents():
    with pytest.raises(ValueError, match="findings.*JSON array"):
        build_interchange({"findings": "nope"})
    with pytest.raises(ValueError, match="non-empty 'url'"):
        build_interchange({"findings": [{"method": "GET"}]})
    with pytest.raises(ValueError, match="profile must be either"):
        build_interchange({"profile": "prod", "findings": []})



def test_unmapped_confirmed_findings_reduce_conservative_precision():
    payload = {
        "tool": "NoisyScanner",
        "browser_enabled": True,
        "findings": [
            {"case_id": "srv-raw", "classification": "confirmed", "evidence": "real lab TP"},
            *[
                {"case_id": f"unmapped:GET:/noise-{index}", "classification": "confirmed"}
                for index in range(10)
            ],
        ],
    }
    report = evaluate_results(payload, browser_enabled=True)
    overall = report["overall"]
    assert overall["true_positives"] == 1
    assert overall["false_positives"] == 0
    assert overall["unmapped_confirmed_findings"] == 10
    assert overall["mapped_confirmed_precision"] == 1.0
    assert overall["confirmed_precision"] == 0.0909


def test_saml_service_route_maps_without_legacy_port_collision():
    result = map_finding(
        {
            'url': f'http://localhost:{SAML_PORT}/saml/acs-relaystate-open?RelayState=x',
            'method': 'GET',
            'parameter': 'RelayState',
        }
    )
    assert result.mapped is True
    assert result.case_id == 'saml-relaystate-open'
