# Open Redirect Academy

An independent, local training lab and ground-truth corpus for open-redirect research and scanner evaluation.

> **Repository bootstrap status:** The repository has been initialized, but the v0.4.0 source snapshot has not yet been imported. Do not clone this repository expecting a runnable lab until the source tree and CI workflow are present.

## Candidate snapshot

The prepared local working candidate contains:

- Eight loopback services: Python/FastAPI, Node.js 22, Java 21, ASP.NET Core .NET 10 and Spring Boot 4.2.1 fixtures.
- 105 labelled cases: 61 vulnerable and 44 safe controls.
- An offline evaluator, guided learner path, Docker Compose stack and release-gate scripts.
- Tests and GitHub Actions workflows for Python 3.11/3.12, Chromium and Docker Compose.

The candidate has not yet passed the complete external release gates. Do not tag or publish v0.4.0 as a release until the configured CI jobs pass.

## Safety

The lab is designed for local, authorized use. Services and published host ports default to loopback. The simulated identity flows use synthetic non-credential markers. The constrained internal-fetch exercise validates each redirect hop against a local service allowlist.

## Project separation

Open Redirect Academy is the target lab and ground-truth corpus. Redirectible is a separate scanner under evaluation. Keep their source trees, repositories and release cycles independent.

## Import the prepared source

Use the prepared source archive from the ChatGPT conversation and follow its `docs/GITHUB_SETUP.md` instructions. Because this repository now has an initial README commit, clone this repository first and copy the extracted source snapshot over that clone before committing and pushing. Do not force-push or push Academy source to `aryanchougule12/redirectible`.
