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

Target catalogue: 113 cases (65 vulnerable, 48 safe), with a dedicated `http-method-redirect` family and 20 learner exercises. These updated totals need full CI confirmation before release.

## Verification checklist

- [ ] Method route tests pass, including empty HEAD body and safe local/external behavior.
- [ ] Manifest count, all vulnerable-to-safe pairings, family metrics and request recipes pass.
- [ ] Learning page exposes the method exercise without exposing expected labels.
- [ ] Ruff and Python 3.11/3.12 tests pass.
- [ ] Wheel builds from the expanded package.
- [ ] Real Chromium regressions pass.
- [ ] ASP.NET Core/Spring build checks remain green.
- [ ] Compose health, smoke and restart checks pass.
- [ ] Record the successful CI run and commit SHA here.

## Next expansion candidates

After the method family is verified, add one family at a time. Candidates include real reverse-proxy normalization, PHP/Go runtime URL parser differences, more realistic OAuth/OIDC lifecycle behavior, signed SAML/state binding, and a broader learner path. Each vulnerable behavior needs a secure counterpart, ground-truth ID, request/evidence metadata, regression test and explicit limitations.
