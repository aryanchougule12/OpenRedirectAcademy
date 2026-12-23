# Scanner-agnostic findings import + evaluation adapter

This package bridges **any** open-redirect scanner to the Open Redirect Academy
evaluator. It ingests a generic scanner-findings document, maps each finding to
an Academy ground-truth `case_id`, and emits the exact interchange format the
existing `redirect_academy.evaluator` consumes, so the pipeline runs
end-to-end:

```
generic scanner JSON  ->  scanner_adapter.build_interchange()
                      ->  Academy interchange document
                      ->  redirect_academy.evaluator.evaluate_results()
                      ->  scorecard (JSON) / render_markdown() (Markdown)
```

The adapter is deliberately **not** tied to any specific scanner product. The
evaluator is imported and used read-only; its scoring and its
browser-denominator logic are reused unchanged.

## 1. Input schema (generic scanner findings document)

A single JSON object:

| Field      | Type   | Required | Notes |
|------------|--------|----------|-------|
| `scanner`  | object | no       | `{ "name": "<tool>", "version": "<ver>" }`. Becomes the scorecard `tool` label as `name@version`. |
| `run_id`   | string | no       | Free-form run identifier, passed through to the scorecard. |
| `profile`  | string | no       | `"http-only"` (default) or `"browser"`. Selects the evaluator denominator. |
| `findings` | array  | **yes**  | List of finding objects (see below). May be empty. |

Each **finding** object:

| Field             | Type           | Required | Notes |
|-------------------|----------------|----------|-------|
| `id`              | string         | no       | Stable scanner-side id, echoed as `source_finding_id`. |
| `url`             | string         | **yes**  | Full probed URL, e.g. `http://localhost:8181/redirect/raw?url=...`. Host/port resolve the lab origin. |
| `method`          | string         | no       | HTTP method, default `GET`. Matched case-insensitively (hard filter). |
| `parameter`       | string         | no       | Query/form/JSON parameter name, **or** the header/cookie name for header/cookie injections. |
| `injection_point` | string         | no       | One of `query`, `form`, `json`, `header`, `cookie`, `path`, `fragment`, `dom`. Advisory. |
| `kind`            | string         | no       | Free-form evidence category (e.g. `open-redirect`, `dom-redirect`). |
| `confidence`      | string         | no       | `confirmed`/`verified`/`high`/`exploited` vs `candidate`/`potential`/`tentative`/`low`/`medium`/`possible`. |
| `confirmed`       | bool           | no       | Boolean alternative to `confidence`. |
| `request`         | object         | no       | Original request (`method`, `url`, `headers`, `body`). Preserved verbatim. |
| `response`        | object         | no       | Original response (`status`, `headers`, `body`). Preserved verbatim. |
| `redirect_chain`  | array          | no       | Ordered hops `{ "url", "status", "location" }`. Preserved verbatim. |
| `browser_evidence`| object         | no       | Dynamic-analysis evidence (`navigated`, `sink`, `final_url`). Preserved verbatim. |
| `evidence`        | string         | no       | Human-readable one-line summary. |

**Confirmed vs candidate** is derived from `confidence` (string) or `confirmed`
(boolean); when neither is present, the finding is treated conservatively as a
**candidate**. Candidates never count as confirmed true/false positives in the
evaluator.

A committed example lives at
[`examples/sample_scan.json`](examples/sample_scan.json). It exercises true
positives, a false positive (a safe allowlist control flagged as exploitable),
an unmapped route (scanner noise), a vulnerable candidate, and a
browser-required DOM finding, while leaving most vulnerable cases unreported
(false negatives).

## 2. Mapping heuristics

`mapping.map_finding` scores every manifest case against a finding using four
robust signals, all normalized:

1. **Origin** - the finding URL host/port is resolved against the lab's
   configured service ports (`redirect_academy.config`). A non-loopback host or
   a port that contradicts the case's `origin` disqualifies the case. Ports map
   to origins `portal, idp, node, java, aspnet, spring, nginx, apache, go, php,
   saml`.
2. **Path** - template-aware equality. Manifest placeholders `{segment}` match
   exactly one path segment and `{segment:path}` match one or more trailing
   segments; an exact (placeholder-free) match scores higher.
3. **Method** - case-insensitive equality; a hard filter.
4. **Parameter / injection point** - the reported parameter (or header/cookie
   name) is compared against the location implied by each case's `parameter`
   and `surface` (query, form, json, header, cookie, path, query-aliases,
   oauth/oidc redirect params). `next[]`-style brackets are normalized away.

Query markers baked into a manifest route (e.g. `/logout?mode=secure`,
`/authorize?mode=secure`) disambiguate safe/vulnerable siblings: a marker case
is rejected unless the finding supplies the marker, and preferred when it does.

The single highest-scoring case wins. Ties and no-match both yield an unmapped
result. Unmapped findings are emitted with a synthetic `unmapped:<method>:<path>`
id so the evaluator lists them under `unmapped_findings` (reported as
unmapped/FP) instead of silently scoring them. A finding that maps to a **safe**
case and is confirmed becomes a false positive in the evaluator.

## 3. Output

`build_interchange` returns a dict that is valid `evaluator.evaluate_results`
input:

* `tool`, `run_id`, `browser_enabled`, `profile` - top-level metadata.
* `findings` - each `{ case_id, classification, evidence, ... }` plus the
  preserved `request` / `response` / `redirect_chain` / `browser_evidence` and
  `source_finding_id` / `mapped` / `mapping_reason`. The evaluator reads only
  `case_id`, `classification` and `evidence`; the extra keys ride along for
  auditing and are ignored by scoring.
* `mapping` - a provenance block (`total_findings`, `mapped`, `unmapped`, and
  per-finding `details`). Ignored by the evaluator.

`run_scorecard` drives the whole pipeline and returns
`(interchange, scorecard)`, where `scorecard` is the evaluator report dict
(`fmt="json"`) or its Markdown rendering (`fmt="markdown"`).

## 4. Usage example

```python
import json
from redirect_academy.scanner_adapter import run_scorecard

document = json.load(open("redirect_academy/scanner_adapter/examples/sample_scan.json"))
interchange, report = run_scorecard(document)          # HTTP-only (from profile)
print(report["overall"]["confirmed_precision"])        # 0.8333
print(report["overall"]["confirmed_recall"])           # 0.0962

# Browser profile scores browser-required cases:
_, browser_report = run_scorecard(document, browser_enabled=True)
```

## 5. Proposed CLI wiring (NOT implemented in `cli.py` here)

`cli.py` is a shared integration-stage file and is intentionally **not** edited
by this adapter. The proposed subcommand, for the integration owner to add:

```
redirect-academy import <scan.json> --output <scorecard> [--format json|markdown]
                                     [--browser-enabled | --http-only]
```

Suggested handler (sketch - to live in `cli.py` at integration time):

```python
def _import(args):
    from .scanner_adapter import run_scorecard
    from .evaluator import render_markdown  # already imported by _evaluate

    document = json.loads(args.scan.read_text(encoding="utf-8"))
    try:
        _interchange, report = run_scorecard(
            document, browser_enabled=args.browser_enabled, fmt="json"
        )
    except ValueError as exc:
        raise SystemExit(f"Invalid scanner document: {exc}") from exc
    content = (
        json.dumps(report, indent=2) + "\n"
        if args.format == "json"
        else render_markdown(report)
    )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(content, encoding="utf-8")
    print(f"Wrote {args.format} scorecard: {args.output}")
```

Parser registration mirrors the existing `evaluate` subcommand (a `scan`
positional, `--output`, `--format`, and a mutually-exclusive
`--browser-enabled` / `--http-only` group defaulting to `None`).

**Alternative - evaluator hook.** Instead of a new subcommand, the existing
`evaluate` command could sniff the input: if the document has a top-level
`scanner`/`findings`-with-`url` shape (rather than `findings`-with-`case_id`),
route it through `scanner_adapter.build_interchange` before
`evaluator.evaluate_results`. That keeps one command for both native and
generic-scanner inputs. Either wiring is a one-file change at the integration
stage and needs no change to `evaluator.py`.
