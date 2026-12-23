#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"
PYTHON_BIN="${PYTHON:-python3}"
REPORT_DIR="${REPORT_DIR:-$ROOT_DIR/reports/release-gate}"
WHEEL_DIR="$REPORT_DIR/wheels"

fail() {
  printf 'RELEASE GATE BLOCKED: %s\n' "$1" >&2
  exit 2
}

missing_commands=()
for command_name in "$PYTHON_BIN" node java javac mvn dotnet docker; do
  if ! command -v "$command_name" >/dev/null 2>&1; then
    missing_commands+=("$command_name")
  fi
done
if ((${#missing_commands[@]})); then
  printf 'RELEASE GATE BLOCKED: missing required commands: %s\n' "${missing_commands[*]}" >&2
  exit 2
fi

docker compose version >/dev/null 2>&1 || fail "Docker Compose v2 plugin is unavailable."
docker info >/dev/null 2>&1 || fail "Docker daemon is not running or the current user cannot access it."

"$PYTHON_BIN" - <<'PY'
import sys
if sys.version_info < (3, 11):
    raise SystemExit(f"Python 3.11+ required; found {sys.version.split()[0]}")
print(f"Python: {sys.version.split()[0]}")
PY

node_major="$(node -p 'Number(process.versions.node.split(".")[0])')"
(( node_major >= 22 )) || fail "Node.js 22+ required; found $(node --version)."
printf 'Node.js: %s\n' "$(node --version)"

java_version="$(java -version 2>&1 | awk -F '"' '/version/ {print $2; exit}')"
[[ -n "$java_version" ]] || fail "Could not determine the Java runtime version."
java_major="${java_version%%.*}"
if [[ "$java_major" == "1" ]]; then
  java_major="$(cut -d. -f2 <<<"$java_version")"
fi
(( java_major >= 21 )) || fail "JDK 21+ required; found Java $java_version."
printf 'Java: %s\n' "$java_version"

dotnet_sdks="$(dotnet --list-sdks)" || fail "dotnet --list-sdks failed."
grep -Eq '^10\.' <<<"$dotnet_sdks" || fail ".NET 10 SDK is required."
dotnet --info

maven_info="$(mvn --version 2>&1)" || fail "Maven could not run."
maven_version="$(sed -n '1s/^Apache Maven \([^ ]*\).*/\1/p' <<<"$maven_info")"
[[ -n "$maven_version" ]] || fail "Could not determine the Maven version."
IFS=. read -r maven_major maven_minor _ <<<"$maven_version"
(( maven_major > 3 || (maven_major == 3 && maven_minor >= 9) )) || fail "Maven 3.9+ required; found $maven_version."
printf 'Maven: %s\n' "$maven_version"

mkdir -p "$REPORT_DIR" "$WHEEL_DIR"
printf '\n== Install Academy development and browser dependencies ==\n'
"$PYTHON_BIN" -m pip install -e '.[dev,browser]'

"$PYTHON_BIN" - <<'PY'
from pathlib import Path
from playwright.sync_api import sync_playwright
with sync_playwright() as playwright:
    executable = Path(playwright.chromium.executable_path)
    if not executable.is_file():
        raise SystemExit(
            "Chromium is not installed for Playwright. Run: python -m playwright install --with-deps chromium"
        )
    print(f"Playwright Chromium: {executable}")
PY

printf '\n== Ruff ==\n'
ruff check .

printf '\n== ASP.NET Core build ==\n'
dotnet build redirect_academy/aspnet_service/Academy.AspNet.csproj --configuration Release

printf '\n== Spring Boot build ==\n'
mvn --batch-mode --no-transfer-progress -f redirect_academy/spring_service/pom.xml -DskipTests package

assert_no_skips() {
  local report="$1"
  "$PYTHON_BIN" - "$report" <<'PY'
import sys
import xml.etree.ElementTree as ET
root = ET.parse(sys.argv[1]).getroot()
suites = list(root) if root.tag == "testsuites" else [root]
tests = sum(int(suite.attrib.get("tests", 0)) for suite in suites)
skipped = sum(int(suite.attrib.get("skipped", 0)) for suite in suites)
failures = sum(int(suite.attrib.get("failures", 0)) for suite in suites)
errors = sum(int(suite.attrib.get("errors", 0)) for suite in suites)
print(f"JUnit summary: {tests} tests, {skipped} skipped, {failures} failures, {errors} errors")
if tests == 0 or skipped or failures or errors:
    raise SystemExit(1)
PY
}

printf '\n== Python, Node, Java, ASP.NET and Spring integration tests ==\n'
"$PYTHON_BIN" -m pytest -q -m 'not browser' --junitxml="$REPORT_DIR/non-browser.xml"
assert_no_skips "$REPORT_DIR/non-browser.xml" || fail "Non-browser tests must execute with zero skips. See $REPORT_DIR/non-browser.xml."

printf '\n== Real Chromium browser tests ==\n'
"$PYTHON_BIN" -m pytest -q -m browser tests/test_browser_live.py --junitxml="$REPORT_DIR/browser.xml"
assert_no_skips "$REPORT_DIR/browser.xml" || fail "Browser tests must execute with zero skips. See $REPORT_DIR/browser.xml."

printf '\n== Build wheel ==\n'
"$PYTHON_BIN" -m pip wheel --no-deps --wheel-dir "$WHEEL_DIR" .

printf '\n== Docker Compose build, health, loopback and restart smoke ==\n'
bash scripts/compose_smoke.sh

printf '\nRELEASE GATE PASSED. Reports: %s\nWheel: %s\n' "$REPORT_DIR" "$WHEEL_DIR"
