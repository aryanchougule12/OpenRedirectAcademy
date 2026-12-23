from __future__ import annotations

import json
import subprocess
import sys

import pytest

from redirect_academy.evaluator import evaluate_results, render_markdown
from redirect_academy.manifest import CASES


def test_http_only_evaluation_excludes_browser_required_cases():
    report = evaluate_results(
        {
            "tool": "Redirectible",
            "run_id": "http-baseline",
            "browser_enabled": False,
            "findings": [
                {"case_id": "srv-raw", "classification": "confirmed", "evidence": "302 Location"},
                {"case_id": "safe-fixed", "classification": "confirmed", "evidence": "fixed target"},
                {"case_id": "dom-query", "classification": "candidate", "evidence": "DOM source inferred"},
                {"case_id": "unknown-route", "classification": "candidate"},
            ],
        }
    )

    assert report["manifest"] == {"total": len(CASES), "vulnerable": 92, "safe": 69}
    assert report["profile"] == "http-only"
    assert report["overall"]["true_positives"] == 1
    assert report["overall"]["false_positives"] == 1
    assert report["overall"]["candidate_vulnerable"] == 0
    assert report["overall"]["not_evaluated"] > 0

    by_id = {row["case_id"]: row for row in report["cases"]}
    assert by_id["dom-query"]["outcome"] == "not_evaluated"
    assert by_id["dom-query"]["observed_classification"] == "candidate"
    assert report["unmapped_findings"][0]["case_id"] == "unknown-route"
    assert report["unmapped_finding_count"] == 1


def test_browser_enabled_evaluation_scores_browser_families_and_candidates():
    report = evaluate_results(
        {
            "tool": "Redirectible",
            "run_id": "browser-run",
            "findings": [
                {"case_id": "dom-query", "classification": "confirmed"},
                {"case_id": "safe-dom-query", "classification": "candidate"},
                {"case_id": "srv-post-form", "classification": "candidate"},
                {"case_id": "safe-fixed", "classification": "candidate"},
            ],
        },
        browser_enabled=True,
    )

    assert report["browser_enabled"] is True
    assert report["overall"]["true_positives"] == 1
    assert report["overall"]["candidate_vulnerable"] == 1
    assert report["overall"]["candidate_safe"] == 2
    assert report["overall"]["not_evaluated"] == 0
    assert report["by_family"]["browser-navigation"]["true_positives"] == 1
    assert report["by_family"]["http-method-redirect"]["applicable"] == 8
    assert report["by_runtime"]["python"]["applicable"] > 0
    assert report["by_runtime"]["java21"]["applicable"] == 4
    assert report["by_runtime"]["dotnet10"]["applicable"] == 4
    assert report["by_runtime"]["springboot4.2"]["applicable"] == 4


def test_evaluator_deduplicates_confirmed_and_candidate_reports_per_case():
    report = evaluate_results(
        {
            "findings": [
                {"case_id": "srv-raw", "classification": "candidate"},
                {"case_id": "srv-raw", "classification": "confirmed"},
            ]
        }
    )
    row = next(item for item in report["cases"] if item["case_id"] == "srv-raw")
    assert row["outcome"] == "confirmed"
    assert row["finding_count"] == 2


def test_evaluator_validates_import_schema():
    with pytest.raises(ValueError, match="findings.*JSON array"):
        evaluate_results({"findings": "not-an-array"})
    with pytest.raises(ValueError, match="unsupported classification"):
        evaluate_results({"findings": [{"case_id": "srv-raw", "classification": "maybe"}]})
    with pytest.raises(ValueError, match="browser_enabled must be a boolean"):
        evaluate_results({"browser_enabled": "yes", "findings": []})
    with pytest.raises(ValueError, match="conflicts with browser_enabled"):
        evaluate_results({"profile": "browser", "browser_enabled": False, "findings": []})
    with pytest.raises(ValueError, match="profile must be either"):
        evaluate_results({"profile": "production", "findings": []})


def test_markdown_scorecard_has_summary_and_case_details():
    report = evaluate_results(
        {"tool": "Redirectible", "run_id": "markdown-check", "findings": []}
    )
    markdown = render_markdown(report)
    assert "# Open Redirect Academy evaluation" in markdown
    assert "## Overall metrics" in markdown
    assert "## By root-cause family" in markdown
    assert "`srv-raw`" in markdown
    assert "not_evaluated" in markdown


def test_evaluate_cli_writes_json_scorecard(tmp_path):
    results_path = tmp_path / "run.json"
    output_path = tmp_path / "reports" / "scorecard.json"
    results_path.write_text(
        json.dumps(
            {
                "tool": "Redirectible",
                "browser_enabled": False,
                "findings": [{"case_id": "srv-raw", "classification": "confirmed"}],
            }
        ),
        encoding="utf-8",
    )
    completed = subprocess.run(
        [
            sys.executable,
            "-m",
            "redirect_academy",
            "evaluate",
            str(results_path),
            "--output",
            str(output_path),
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    scorecard = json.loads(output_path.read_text(encoding="utf-8"))
    assert "Wrote json scorecard" in completed.stdout
    assert scorecard["overall"]["true_positives"] == 1


def test_evaluate_cli_reports_malformed_schema_without_traceback(tmp_path):
    results_path = tmp_path / "bad.json"
    output_path = tmp_path / "scorecard.json"
    results_path.write_text(json.dumps({"findings": "not-an-array"}), encoding="utf-8")
    completed = subprocess.run(
        [
            sys.executable,
            "-m",
            "redirect_academy",
            "evaluate",
            str(results_path),
            "--output",
            str(output_path),
        ],
        capture_output=True,
        text=True,
    )
    assert completed.returncode != 0
    assert "Invalid results input: The 'findings' field must be a JSON array" in completed.stderr
    assert "Traceback" not in completed.stderr
