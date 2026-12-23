# Independent evaluation runner

The Academy evaluator scores an exported scanner run against the local ground-truth manifest. It is deliberately scanner-independent: it does not import Redirectible, invoke scanner code, or expose the manifest through a target HTTP route.

## Input format

Save one JSON object per scan run:

```json
{
  "tool": "Redirectible",
  "run_id": "baseline-001",
  "profile": "http-only",
  "browser_enabled": false,
  "findings": [
    {
      "case_id": "srv-raw",
      "classification": "confirmed",
      "evidence": "reports/baseline-001/srv-raw/response.json"
    },
    {
      "case_id": "dom-query",
      "classification": "candidate",
      "evidence": "browser-test-not-run"
    }
  ]
}
```

`case_id` must match a manifest ID. `classification` is exactly `confirmed` or `candidate`. `evidence` is optional and should be a short evidence path or identifier, not a large embedded response. Multiple findings for one case are grouped; a confirmed result takes precedence over candidates for that case. Unknown case IDs are retained in `unmapped_findings` and do not affect the metrics.

## Generate a scorecard

```bash
redirect-academy evaluate run-results.json --output reports/scorecard.json
redirect-academy evaluate run-results.json --format markdown --output reports/scorecard.md
```

The evaluator reads `browser_enabled` from the input by default. Override it only when needed:

```bash
redirect-academy evaluate run-results.json --http-only --output reports/http-only.json
redirect-academy evaluate run-results.json --browser-enabled --output reports/browser.json
```

Set `--browser-enabled` only after the run actually exercised the browser-required cases with a real browser. If browser testing was not performed, those cases are marked `not_evaluated` and excluded from both vulnerable and safe denominators. Any candidate recorded for such a case remains visible as `observed_classification`, but is not scored as a confirmed finding.

## Metrics and interpretation

- **Confirmed precision** = confirmed vulnerable cases / all confirmed cases, including confirmed findings on safe controls in the denominator.
- **Confirmed recall** = confirmed vulnerable cases / applicable vulnerable cases.
- **Candidate-inclusive precision/recall** include candidates separately; candidates never count as confirmed true positives or false positives.
- **False negatives** in the report mean vulnerable cases without a confirmed finding. Candidate detections are also included in this count because they are not confirmed.
- **Safe candidates** are displayed separately and do not count as confirmed false positives.
- Metrics are broken down by difficulty, root-cause family, input surface, and runtime. This avoids treating multiple parameter aliases or redirect status variants as independent root causes.

The report is a benchmark score for this Academy version, not a claim of production accuracy. Keep HTTP-only and browser-enabled runs separate, preserve their raw evidence, and repeat the same profiles after each scanner change.
