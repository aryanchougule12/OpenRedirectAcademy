"""Scanner-agnostic findings import + evaluation adapter.

Pipeline::

    generic scanner JSON  ->  build_interchange()  ->  Academy interchange doc
                          ->  redirect_academy.evaluator.evaluate_results()
                          ->  scorecard (JSON) / render_markdown() (Markdown)

``build_interchange`` maps every finding to a manifest ``case_id`` using the
heuristics in :mod:`redirect_academy.scanner_adapter.mapping`, preserves the
original request/response, redirect chain and browser evidence, distinguishes
confirmed vs candidate findings, and emits exactly the JSON object that the
existing evaluator consumes. The evaluator is imported and called read-only;
this module never mutates or re-implements its scoring.
"""

from __future__ import annotations

from typing import Any

from .. import evaluator
from .mapping import map_finding
from .schema import (
    classify_confidence,
    scanner_label,
    validate_document,
)


def _evidence_summary(finding: dict[str, Any], mapping_reason: str) -> str:
    """Compose a compact, string evidence line the evaluator will retain."""
    parts: list[str] = []
    kind = finding.get("kind")
    if isinstance(kind, str) and kind:
        parts.append(kind)
    response = finding.get("response")
    if isinstance(response, dict):
        status = response.get("status")
        if status is not None:
            parts.append(f"status={status}")
        headers = response.get("headers")
        if isinstance(headers, dict):
            location = headers.get("Location") or headers.get("location")
            if location:
                parts.append(f"Location={location}")
    chain = finding.get("redirect_chain")
    if isinstance(chain, list) and chain:
        parts.append(f"chain_hops={len(chain)}")
    browser = finding.get("browser_evidence")
    if isinstance(browser, dict):
        sink = browser.get("sink")
        final_url = browser.get("final_url")
        if sink:
            parts.append(f"sink={sink}")
        if final_url:
            parts.append(f"final_url={final_url}")
    explicit = finding.get("evidence")
    if isinstance(explicit, str) and explicit:
        parts.append(explicit)
    if not parts:
        parts.append(mapping_reason)
    return "; ".join(parts)


def _preserved(finding: dict[str, Any]) -> dict[str, Any]:
    """Carry original request/response, redirect chain and browser evidence."""
    preserved: dict[str, Any] = {}
    for key in ("request", "response", "redirect_chain", "browser_evidence"):
        if key in finding and finding[key] is not None:
            preserved[key] = finding[key]
    return preserved


def _unmapped_case_id(finding: dict[str, Any], index: int) -> str:
    """A synthetic, clearly-non-manifest id so the evaluator lists it as unmapped."""
    from urllib.parse import urlsplit

    path = urlsplit(finding.get("url") or "").path or f"finding-{index}"
    return f"unmapped:{finding.get('method', 'GET')}:{path}"


def build_interchange(
    document: Any, *, browser_enabled: bool | None = None
) -> dict[str, Any]:
    """Validate a scanner document and build the Academy interchange payload.

    The returned dict is directly consumable by
    :func:`redirect_academy.evaluator.evaluate_results`. Findings that cannot be
    mapped to any manifest case are emitted with a synthetic ``unmapped:`` id so
    the evaluator reports them in its ``unmapped_findings`` section rather than
    scoring them. A ``mapping`` block records per-finding mapping provenance and
    is ignored by the evaluator.
    """
    document = validate_document(document)
    findings = document["findings"]

    profile = document.get("profile")
    if browser_enabled is None:
        browser_enabled = profile == "browser"
    effective_profile = "browser" if browser_enabled else "http-only"

    interchange_findings: list[dict[str, Any]] = []
    mapping_report: list[dict[str, Any]] = []

    for index, finding in enumerate(findings):
        classification = classify_confidence(finding)
        result = map_finding(finding)
        finding_id = finding.get("id") or f"finding-{index}"

        if result.mapped and result.case_id is not None:
            case_id = result.case_id
            is_unmapped = False
        else:
            case_id = _unmapped_case_id(finding, index)
            is_unmapped = True

        item: dict[str, Any] = {
            "case_id": case_id,
            "classification": classification,
            "evidence": _evidence_summary(finding, result.reason),
            "source_finding_id": finding_id,
            "mapped": result.mapped,
            "mapping_reason": result.reason,
        }
        item.update(_preserved(finding))
        interchange_findings.append(item)

        mapping_report.append(
            {
                "source_finding_id": finding_id,
                "url": finding.get("url"),
                "method": finding.get("method", "GET"),
                "parameter": finding.get("parameter"),
                "classification": classification,
                "mapped": result.mapped,
                "case_id": result.case_id,
                "expected": result.expected,
                "reason": result.reason,
                "candidates": list(result.candidates),
                "unmapped_emitted_as": case_id if is_unmapped else None,
            }
        )

    payload: dict[str, Any] = {
        "tool": scanner_label(document),
        "run_id": document.get("run_id"),
        "browser_enabled": browser_enabled,
        "profile": effective_profile,
        "findings": interchange_findings,
        "mapping": {
            "profile": effective_profile,
            "total_findings": len(findings),
            "mapped": sum(1 for row in mapping_report if row["mapped"]),
            "unmapped": sum(1 for row in mapping_report if not row["mapped"]),
            "details": mapping_report,
        },
    }
    return payload


def run_scorecard(
    document: Any,
    *,
    browser_enabled: bool | None = None,
    fmt: str = "json",
) -> tuple[dict[str, Any], dict[str, Any] | str]:
    """Run the full pipeline and return ``(interchange, scorecard)``.

    ``scorecard`` is the evaluator's report dict when ``fmt='json'`` or its
    rendered Markdown string when ``fmt='markdown'``. The evaluator is the real
    one from :mod:`redirect_academy.evaluator`; its browser-denominator logic is
    reused via ``browser_enabled``.
    """
    interchange = build_interchange(document, browser_enabled=browser_enabled)
    report = evaluator.evaluate_results(
        interchange, browser_enabled=interchange["browser_enabled"]
    )
    if fmt == "markdown":
        return interchange, evaluator.render_markdown(report)
    if fmt != "json":
        raise ValueError("fmt must be either 'json' or 'markdown'")
    return interchange, report
