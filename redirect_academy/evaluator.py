"""Offline, scanner-independent scorecard generation for Academy run results.

The evaluator consumes a small JSON interchange format. It never imports or
executes a scanner and the ground-truth manifest remains local to this package.
"""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from .manifest import CASES, as_dicts

CONFIRMED = "confirmed"
CANDIDATE = "candidate"
VALID_CLASSIFICATIONS = {CONFIRMED, CANDIDATE}


def _ratio(numerator: int, denominator: int) -> float | None:
    return round(numerator / denominator, 4) if denominator else None


def _metrics(rows: list[dict[str, Any]]) -> dict[str, int | float | None]:
    applicable = [row for row in rows if row["outcome"] != "not_evaluated"]
    vulnerable = [row for row in applicable if row["expected"] == "vulnerable"]
    safe = [row for row in applicable if row["expected"] == "safe"]
    true_positives = sum(row["outcome"] == CONFIRMED for row in vulnerable)
    false_negatives = len(vulnerable) - true_positives
    candidates_vulnerable = sum(row["outcome"] == CANDIDATE for row in vulnerable)
    false_positives = sum(row["outcome"] == CONFIRMED for row in safe)
    candidates_safe = sum(row["outcome"] == CANDIDATE for row in safe)
    true_negatives = sum(row["outcome"] == "not_found" for row in safe)
    confirmed_findings = true_positives + false_positives
    all_findings = confirmed_findings + candidates_vulnerable + candidates_safe

    return {
        "cases": len(rows),
        "applicable": len(applicable),
        "not_evaluated": len(rows) - len(applicable),
        "vulnerable_applicable": len(vulnerable),
        "safe_applicable": len(safe),
        "true_positives": true_positives,
        "false_negatives": false_negatives,
        "false_positives": false_positives,
        "true_negatives": true_negatives,
        "candidate_vulnerable": candidates_vulnerable,
        "candidate_safe": candidates_safe,
        "confirmed_precision": _ratio(true_positives, confirmed_findings),
        "confirmed_recall": _ratio(true_positives, len(vulnerable)),
        "candidate_inclusive_precision": _ratio(
            true_positives + candidates_vulnerable, all_findings
        ),
        "candidate_inclusive_recall": _ratio(
            true_positives + candidates_vulnerable, len(vulnerable)
        ),
    }


def _group_metrics(
    rows: list[dict[str, Any]], group_key: str
) -> dict[str, dict[str, int | float | None]]:
    groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in rows:
        groups[str(row[group_key])].append(row)
    return {name: _metrics(group) for name, group in sorted(groups.items())}


def evaluate_results(
    payload: dict[str, Any], *, browser_enabled: bool | None = None
) -> dict[str, Any]:
    """Score imported scanner findings against the local Academy manifest.

    Input format::

        {
          "tool": "Redirectible",
          "run_id": "baseline-001",
          "browser_enabled": false,
          "findings": [
            {"case_id": "srv-raw", "classification": "confirmed", "evidence": "..."},
            {"case_id": "dom-query", "classification": "candidate"}
          ]
        }

    A browser-required case is excluded from the applicable denominator when
    browser testing was not enabled, even if a scanner supplied a candidate.
    Candidate findings are reported separately and never count as confirmed
    true positives or false positives.
    """
    if not isinstance(payload, dict):
        raise ValueError("Results input must be a JSON object")
    findings = payload.get("findings", [])
    if not isinstance(findings, list):
        raise ValueError("The 'findings' field must be a JSON array")

    if browser_enabled is None:
        browser_enabled = payload.get("browser_enabled", False)
    if not isinstance(browser_enabled, bool):
        raise ValueError("browser_enabled must be a boolean")

    requested_profile = payload.get("profile")
    if requested_profile not in {None, "http-only", "browser"}:
        raise ValueError("profile must be either 'http-only' or 'browser'")
    effective_profile = "browser" if browser_enabled else "http-only"
    if requested_profile is not None and requested_profile != effective_profile:
        raise ValueError(
            f"profile {requested_profile!r} conflicts with browser_enabled={browser_enabled}"
        )

    known_cases = {case.case_id: case for case in CASES}
    case_records = {record["case_id"]: record for record in as_dicts()}
    classified: dict[str, set[str]] = defaultdict(set)
    evidence: dict[str, list[dict[str, str]]] = defaultdict(list)
    unmapped: list[dict[str, str]] = []

    for index, finding in enumerate(findings):
        if not isinstance(finding, dict):
            raise ValueError(f"Finding at index {index} must be a JSON object")
        case_id = finding.get("case_id")
        classification = finding.get("classification")
        if not isinstance(case_id, str) or not case_id.strip():
            raise ValueError(f"Finding at index {index} must include a non-empty case_id")
        if not isinstance(classification, str):
            raise ValueError(f"Finding for {case_id!r} must include classification")
        classification = classification.lower()
        if classification not in VALID_CLASSIFICATIONS:
            raise ValueError(
                f"Finding for {case_id!r} has unsupported classification "
                f"{classification!r}; use 'confirmed' or 'candidate'"
            )

        item = {"case_id": case_id, "classification": classification}
        detail = finding.get("evidence")
        if isinstance(detail, str) and detail:
            item["evidence"] = detail
        if case_id not in known_cases:
            unmapped.append(item)
            continue
        classified[case_id].add(classification)
        evidence[case_id].append(item)

    rows: list[dict[str, Any]] = []
    for case in CASES:
        record = case_records[case.case_id]
        observed = classified.get(case.case_id, set())
        if CONFIRMED in observed:
            observed_classification = CONFIRMED
        elif CANDIDATE in observed:
            observed_classification = CANDIDATE
        else:
            observed_classification = "not_found"

        is_not_evaluated = record["browser_required"] and not browser_enabled
        outcome = "not_evaluated" if is_not_evaluated else observed_classification
        rows.append(
            {
                "case_id": case.case_id,
                "expected": case.expected,
                "outcome": outcome,
                "observed_classification": observed_classification,
                "difficulty": case.difficulty,
                "level": case.level,
                "family_id": record["family_id"],
                "surface": case.surface,
                "runtime": record["runtime"],
                "browser_required": record["browser_required"],
                "secure_control_id": record["secure_control_id"],
                "sink_bound": record["sink_bound"],
                "finding_count": len(evidence.get(case.case_id, [])),
                "evidence": evidence.get(case.case_id, []),
            }
        )

    overall = _metrics(rows)
    unmapped_confirmed = sum(
        finding["classification"] == CONFIRMED for finding in unmapped
    )
    # Preserve mapped-only precision, but make the headline conservative:
    # confirmed alerts without a ground-truth mapping are unverified positives.
    overall["mapped_confirmed_precision"] = overall["confirmed_precision"]
    overall["unmapped_confirmed_findings"] = unmapped_confirmed
    overall["confirmed_precision"] = _ratio(
        overall["true_positives"],
        overall["true_positives"] + overall["false_positives"] + unmapped_confirmed,
    )

    return {
        "report_schema_version": "1.0",
        "academy_version": "0.4.0",
        "tool": payload.get("tool"),
        "run_id": payload.get("run_id"),
        "profile": effective_profile,
        "browser_enabled": browser_enabled,
        "manifest": {
            "total": len(CASES),
            "vulnerable": sum(case.expected == "vulnerable" for case in CASES),
            "safe": sum(case.expected == "safe" for case in CASES),
        },
        "overall": overall,
        "by_difficulty": _group_metrics(rows, "difficulty"),
        "by_family": _group_metrics(rows, "family_id"),
        "by_surface": _group_metrics(rows, "surface"),
        "by_runtime": _group_metrics(rows, "runtime"),
        "cases": rows,
        "unmapped_findings": unmapped,
        "unmapped_finding_count": len(unmapped),
    }


def render_markdown(report: dict[str, Any]) -> str:
    """Render a portable Markdown summary and case-level audit table."""
    overall = report["overall"]
    lines = [
        "# Open Redirect Academy evaluation",
        "",
        f"- Academy version: `{report['academy_version']}`",
        f"- Tool: `{report.get('tool') or 'unspecified'}`",
        f"- Run ID: `{report.get('run_id') or 'unspecified'}`",
        f"- Profile: `{report['profile']}`",
        f"- Browser enabled: `{str(report['browser_enabled']).lower()}`",
        f"- Manifest: {report['manifest']['total']} cases ({report['manifest']['vulnerable']} vulnerable, {report['manifest']['safe']} safe)",
        "",
        "## Overall metrics",
        "",
        "| Metric | Result |",
        "|---|---:|",
    ]
    for key, label in (
        ("applicable", "Applicable cases"),
        ("not_evaluated", "Not evaluated"),
        ("true_positives", "Confirmed true positives"),
        ("false_negatives", "Confirmed false negatives"),
        ("false_positives", "Confirmed false positives"),
        ("true_negatives", "True negatives"),
        ("candidate_vulnerable", "Vulnerable candidates"),
        ("candidate_safe", "Safe candidates"),
        ("confirmed_precision", "Confirmed precision (unmapped confirmed alerts penalized)"),
        ("mapped_confirmed_precision", "Mapped-only confirmed precision"),
        ("unmapped_confirmed_findings", "Unmapped confirmed findings"),
        ("confirmed_recall", "Confirmed recall"),
        ("candidate_inclusive_precision", "Candidate-inclusive precision"),
        ("candidate_inclusive_recall", "Candidate-inclusive recall"),
    ):
        value = overall[key]
        display = "n/a" if value is None else f"{value:.1%}" if isinstance(value, float) else str(value)
        lines.append(f"| {label} | {display} |")

    for section, title in (
        ("by_difficulty", "By difficulty"),
        ("by_family", "By root-cause family"),
        ("by_surface", "By input surface"),
        ("by_runtime", "By runtime"),
    ):
        lines.extend(["", f"## {title}", "", "| Group | Vulnerable TP | Safe FP | Candidates (V/S) | Not evaluated |", "|---|---:|---:|---:|---:|"])
        for group, metrics in report[section].items():
            candidates = f"{metrics['candidate_vulnerable']}/{metrics['candidate_safe']}"
            lines.append(
                f"| {group} | {metrics['true_positives']} | {metrics['false_positives']} | "
                f"{candidates} | {metrics['not_evaluated']} |"
            )

    lines.extend(
        [
            "",
            "## Case results",
            "",
            "| Case ID | Expected | Outcome | Difficulty | Family | Evidence count |",
            "|---|---|---|---|---|---:|",
        ]
    )
    for row in report["cases"]:
        lines.append(
            f"| `{row['case_id']}` | {row['expected']} | {row['outcome']} | "
            f"{row['difficulty']} | `{row['family_id']}` | {row['finding_count']} |"
        )

    if report["unmapped_findings"]:
        lines.extend(["", "## Unmapped findings", ""])
        for finding in report["unmapped_findings"]:
            lines.append(
                f"- `{finding['case_id']}` — {finding['classification']}"
            )
    lines.append("")
    return "\n".join(lines)
