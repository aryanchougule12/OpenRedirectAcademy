# Publish the Academy to its own GitHub repository

The Academy and Redirectible are separate projects and must remain in separate repositories. Do not push this source to `aryanchougule12/redirectible`.

## 1. Create an empty repository

On GitHub, create a repository named `open-redirect-academy` under the intended owner. Use **Private** initially unless there is a deliberate decision to publish the lab. Do not initialize it with a README, `.gitignore`, or license because this source package already contains those files.

## 2. If you are starting from the downloadable source ZIP

Extract the ZIP, open a terminal in the extracted `open-redirect-academy` directory, and initialize a new local Git repository:

```bash
git init -b release-candidate/v0.4.0
git add -A
git diff --cached --check
git status --short
git commit -m "Prepare Open Redirect Academy v0.4.0 release candidate"
```

The source ZIP deliberately does not include a `.git` directory or prior Git history. This creates a fresh repository for the candidate snapshot.

## 3. If you are using the existing working checkout instead

The existing checkout has an `origin` remote that points to a local Git bundle, not GitHub. Leave it unchanged. Create and commit the release-candidate branch:

```bash
git switch -c release-candidate/v0.4.0
git add -A
git diff --cached --check
git status --short
git commit -m "Prepare Open Redirect Academy v0.4.0 release candidate"
```

## 4. Add the new GitHub remote and publish the candidate

Replace `<owner>` with the GitHub account or organization that owns the new repository:

```bash
git remote add github https://github.com/<owner>/open-redirect-academy.git
```

For the fresh repository created from the ZIP, run:

```bash
git push -u github HEAD:main
```

For the existing checkout, run:

```bash
git push -u github release-candidate/v0.4.0:main
```

Both commands create the new repository's initial `main` branch and trigger Actions. The existing bundle-based `origin` is not used for this push. Do not create the v0.4.0 release tag yet.

## 5. Let GitHub Actions run the release checks

The workflow `.github/workflows/ci.yml` runs on push, pull request, and manual dispatch. It contains:

- Python 3.11 and 3.12 test/build matrix with Node 22, JDK 21, .NET 10, Maven and Ruff.
- Real Chromium integration tests using Playwright.
- Docker Compose build, health, loopback-only publication, vulnerable/safe route, and restart-recovery checks.

Open the repository's **Actions** tab and inspect every job. A green workflow is necessary but not sufficient: inspect the logs and confirm no tests were skipped unexpectedly. The non-browser job has the .NET and Maven toolchains and should execute those framework integration tests, not skip them. Download and retain both wheel artifacts for later verification.

## 6. Run the same release gates locally

On a workstation with Python 3.11+, Node 22+, JDK 21+, .NET 10 SDK, Maven 3.9+, Docker Engine with Compose v2, and Playwright Chromium installed, use a virtual environment:

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev,browser]"
python -m playwright install --with-deps chromium
bash scripts/release_gate.sh
```

The script also installs the development/browser extras, then verifies that the Playwright Chromium binary is present. The explicit install commands above ensure the browser binary matches the installed Playwright package.

The script is intentionally strict. It reports missing toolchains together and fails when a test suite reports skips, failures, or errors. It stores JUnit reports and the built wheel under `reports/release-gate/`.

## 7. Release decision

Do not tag `v0.4.0` until:

1. All four GitHub Actions jobs pass: the Python 3.11 and 3.12 matrix entries, browser integration, and Compose integration.
2. Python 3.11/3.12, .NET 10, Spring Boot, Ruff, and real-browser tests execute without unexpected skips.
3. Docker Compose startup, health, loopback publication, route checks, and restart recovery pass.
4. The final wheel installs outside the source checkout and exports the 161-case manifest.
5. The final commit diff and release notes are reviewed.

Only then tag and publish the source/wheel. Keep the version at `0.4.0` while it remains a candidate.

