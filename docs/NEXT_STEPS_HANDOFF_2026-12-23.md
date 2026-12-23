# Open Redirect Academy — handoff (2026-12-23)

## Scope and separation

The Academy is an independent training target and ground-truth corpus. Redirectible has not been changed. Keep the Academy's implementation, expected labels and tests independent of any scanner being evaluated.

## Stabilized baseline

Commit `88a1c20f49e76185c68b347ae19465e8247975df` passed every GitHub Actions job: Python 3.11/3.12 lint, tests and wheel builds; real Chromium regressions; .NET 10 and Spring Boot builds; and Docker Compose health, smoke and restart checks.

## HTTP-method family added

Commit `ff797023497952a65283547f8c63b9d41d36533e` adds these redirect routes and matching secure controls:

- HEAD: 302 with an empty response body.
- PUT: JSON `next` value and 307.
- PATCH: JSON `next` value and 308.
- DELETE: query `next` value and 303.

The secure counterparts reject external destinations and accept a validated same-origin dashboard path. Regression tests use `follow_redirects=False` so the original status and Location are visible.

Target catalogue: 113 cases (65 vulnerable, 48 safe), with a dedicated `http-method-redirect` family and 20 learner exercises. This expanded revision passed all GitHub Actions gates on commit `25239f780955073d223201545f308275ee78249b` in [run #12](https://github.com/aryanchougule12/OpenRedirectAcademy/actions/runs/51317255785).

## Verification checklist

- [x] Method route tests pass, including empty HEAD body and safe local/external behavior.
- [x] Manifest count, all vulnerable-to-safe pairings, family metrics and request recipes pass.
- [x] Learning page exposes the method exercise without exposing expected labels.
- [x] Ruff and Python 3.11/3.12 tests pass.
- [x] Wheel builds from the expanded package.
- [x] Real Chromium regressions pass.
- [x] ASP.NET Core/Spring build checks remain green.
- [x] Compose health, method smoke and restart checks pass.
- [x] Verified on commit `25239f780955073d223201545f308275ee78249b`; [CI run #12 passed](https://github.com/aryanchougule12/OpenRedirectAcademy/actions/runs/51317255785).

## Next expansion candidates

After the method family is verified, add one family at a time. Candidates include real reverse-proxy normalization, PHP/Go runtime URL parser differences, more realistic OAuth/OIDC lifecycle behavior, signed SAML/state binding, and a broader learner path. Each vulnerable behavior needs a secure counterpart, ground-truth ID, request/evidence metadata, regression test and explicit limitations.
