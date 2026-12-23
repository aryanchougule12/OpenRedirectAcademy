from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx
import pytest
import pytest_asyncio

from runtime_support import skip_or_fail_missing_runtime

from redirect_academy.attacker import app as attacker_app
from redirect_academy.idp import app as idp_app
from redirect_academy.internal import app as internal_app
from redirect_academy.portal import app as portal_app

PROJECT = Path(__file__).resolve().parents[1]
HEALTH_URLS = [
    "http://localhost:8181/health",
    "http://localhost:8182/health",
    "http://localhost:8183/health",
    "http://localhost:8184/health",
]
NODE_HEALTH_URL = "http://localhost:8185/health"
JAVA_HEALTH_URL = "http://localhost:8186/health"
ASPNET_HEALTH_URL = "http://localhost:8187/health"
SPRING_HEALTH_URL = "http://localhost:8188/health"


@pytest_asyncio.fixture
async def portal_client():
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=portal_app), base_url="http://localhost:8181") as client:
        yield client


@pytest_asyncio.fixture
async def idp_client():
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=idp_app), base_url="http://localhost:8182") as client:
        yield client


@pytest_asyncio.fixture
async def internal_client():
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=internal_app), base_url="http://localhost:8184") as client:
        yield client


@pytest_asyncio.fixture
async def attacker_client():
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=attacker_app), base_url="http://localhost:8183") as client:
        yield client


@pytest.fixture(scope="session")
def live_services():
    """Start the four real HTTP services for integration tests, if needed."""
    env = os.environ.copy()
    env.setdefault("PYTHONUNBUFFERED", "1")

    def all_ready() -> bool:
        try:
            return all(httpx.get(url, timeout=0.35).status_code == 200 for url in HEALTH_URLS)
        except httpx.HTTPError:
            return False

    process = None
    if not all_ready():
        process = subprocess.Popen(
            [sys.executable, "-m", "redirect_academy", "serve"],
            cwd=PROJECT,
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline and not all_ready():
            time.sleep(0.2)
        if not all_ready():
            process.terminate()
            skip_or_fail_missing_runtime("Could not start the local multi-service lab on ports 8181–8184")
    yield
    if process is not None:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()


@pytest.fixture(scope="session")
def node_service(live_services):
    """Start the real Node.js parser sidecar for Node-specific integration tests."""
    try:
        if httpx.get(NODE_HEALTH_URL, timeout=0.35).status_code == 200:
            yield
            return
    except httpx.HTTPError:
        pass

    node = shutil.which("node")
    if node is None:
        skip_or_fail_missing_runtime("Node.js 22 or newer is required for Node URL parser exercises")

    env = os.environ.copy()
    env.update(
        {
            "NODE_BIND": "127.0.0.1",
            "NODE_PORT": "8185",
            "NODE_ORIGIN": "http://localhost:8185",
            "ATTACKER_ORIGIN": "http://localhost:8183",
        }
    )
    script = PROJECT / "redirect_academy" / "node_service" / "server.cjs"
    process = subprocess.Popen(
        [node, str(script)],
        cwd=PROJECT,
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    deadline = time.monotonic() + 10
    ready = False
    while time.monotonic() < deadline:
        if process.poll() is not None:
            pytest.fail("Node.js parser sidecar exited before becoming healthy")
        try:
            response = httpx.get(NODE_HEALTH_URL, timeout=0.35)
            if response.status_code == 200 and response.json().get("status") == "ok":
                ready = True
                break
        except httpx.HTTPError:
            time.sleep(0.1)
    if not ready:
        process.terminate()
        pytest.fail("Node.js parser sidecar did not become healthy on localhost:8185")

    yield
    process.terminate()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()


@pytest.fixture(scope="session")
def java_service(live_services):
    """Compile and start the runtime-backed Java URI parser sidecar."""
    try:
        response = httpx.get(JAVA_HEALTH_URL, timeout=0.35)
        if response.status_code == 200 and response.json().get("status") == "ok":
            yield
            return
    except httpx.HTTPError:
        pass

    javac = shutil.which("javac")
    java = shutil.which("java")
    if javac is None or java is None:
        skip_or_fail_missing_runtime("JDK 21 or newer is required for Java URI parser exercises")

    source = PROJECT / "redirect_academy" / "java_service" / "RedirectParserServer.java"
    with tempfile.TemporaryDirectory(prefix="academy-java-") as build_dir:
        compile_result = subprocess.run(
            [javac, "--add-modules", "jdk.httpserver", "-d", build_dir, str(source)],
            cwd=PROJECT,
            capture_output=True,
            text=True,
        )
        if compile_result.returncode != 0:
            pytest.fail(f"Java parser sidecar failed to compile: {compile_result.stderr}")

        env = os.environ.copy()
        env.update(
            {
                "JAVA_BIND": "127.0.0.1",
                "JAVA_PORT": "8186",
                "JAVA_ORIGIN": "http://localhost:8186",
                "ATTACKER_ORIGIN": "http://localhost:8183",
            }
        )
        process = subprocess.Popen(
            [java, "--add-modules", "jdk.httpserver", "-cp", build_dir, "RedirectParserServer"],
            cwd=PROJECT,
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        deadline = time.monotonic() + 12
        ready = False
        while time.monotonic() < deadline:
            if process.poll() is not None:
                pytest.fail("Java parser sidecar exited before becoming healthy")
            try:
                response = httpx.get(JAVA_HEALTH_URL, timeout=0.35)
                if response.status_code == 200 and response.json().get("status") == "ok":
                    ready = True
                    break
            except httpx.HTTPError:
                time.sleep(0.1)
        if not ready:
            process.terminate()
            pytest.fail("Java parser sidecar did not become healthy on localhost:8186")

        yield
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()


@pytest.fixture(scope="session")
def aspnet_service(live_services):
    """Build and start the real ASP.NET Core runtime fixture when .NET is installed."""
    try:
        response = httpx.get(ASPNET_HEALTH_URL, timeout=0.35)
        if response.status_code == 200 and response.json().get("status") == "ok":
            yield
            return
    except httpx.HTTPError:
        pass

    dotnet = shutil.which("dotnet")
    if dotnet is None:
        skip_or_fail_missing_runtime(".NET 10 SDK is required for ASP.NET Core redirect exercises")

    project = PROJECT / "redirect_academy" / "aspnet_service" / "Academy.AspNet.csproj"
    env = os.environ.copy()
    env.update(
        {
            "ASPNETCORE_URLS": "http://127.0.0.1:8187",
            "ASPNET_PORT": "8187",
            "ASPNET_ORIGIN": "http://localhost:8187",
            "ATTACKER_ORIGIN": "http://localhost:8183",
            "ASPNETCORE_ENVIRONMENT": "Production",
        }
    )
    build_result = subprocess.run(
        [dotnet, "build", str(project), "--configuration", "Release", "--nologo"],
        cwd=PROJECT,
        env=env,
        capture_output=True,
        text=True,
    )
    if build_result.returncode != 0:
        pytest.fail(f"ASP.NET Core fixture failed to build: {build_result.stderr[-4000:]}")

    assembly = project.parent / "bin" / "Release" / "net10.0" / "Academy.AspNet.dll"
    process = subprocess.Popen(
        [dotnet, str(assembly)],
        cwd=PROJECT,
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    deadline = time.monotonic() + 20
    ready = False
    while time.monotonic() < deadline:
        if process.poll() is not None:
            pytest.fail("ASP.NET Core fixture exited before becoming healthy")
        try:
            response = httpx.get(ASPNET_HEALTH_URL, timeout=0.5)
            if response.status_code == 200 and response.json().get("status") == "ok":
                ready = True
                break
        except httpx.HTTPError:
            time.sleep(0.15)
    if not ready:
        process.terminate()
        pytest.fail("ASP.NET Core fixture did not become healthy on localhost:8187")

    yield
    process.terminate()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()


@pytest.fixture(scope="session")
def spring_service(live_services):
    """Build and start the actual Spring Boot MVC application when Maven is installed."""
    try:
        response = httpx.get(SPRING_HEALTH_URL, timeout=0.35)
        if response.status_code == 200 and response.json().get("status") == "ok":
            yield
            return
    except httpx.HTTPError:
        pass

    maven = shutil.which("mvn")
    java = shutil.which("java")
    if maven is None or java is None:
        skip_or_fail_missing_runtime("Maven and JDK 21 are required for Spring Boot redirect exercises")

    project_dir = PROJECT / "redirect_academy" / "spring_service"
    build_result = subprocess.run(
        [maven, "--batch-mode", "--no-transfer-progress", "-DskipTests", "package"],
        cwd=project_dir,
        capture_output=True,
        text=True,
    )
    if build_result.returncode != 0:
        pytest.fail(f"Spring Boot fixture failed to build: {build_result.stderr[-4000:]}")

    env = os.environ.copy()
    env.update(
        {
            "SERVER_ADDRESS": "127.0.0.1",
            "SERVER_PORT": "8188",
            "ACADEMY_ORIGIN": "http://localhost:8188",
            "ACADEMY_ATTACKER_ORIGIN": "http://localhost:8183",
        }
    )
    jar = project_dir / "target" / "open-redirect-academy-spring.jar"
    process = subprocess.Popen(
        [java, "-jar", str(jar)],
        cwd=project_dir,
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    deadline = time.monotonic() + 30
    ready = False
    while time.monotonic() < deadline:
        if process.poll() is not None:
            pytest.fail("Spring Boot fixture exited before becoming healthy")
        try:
            response = httpx.get(SPRING_HEALTH_URL, timeout=0.5)
            if response.status_code == 200 and response.json().get("status") == "ok":
                ready = True
                break
        except httpx.HTTPError:
            time.sleep(0.2)
    if not ready:
        process.terminate()
        pytest.fail("Spring Boot fixture did not become healthy on localhost:8188")

    yield
    process.terminate()
    try:
        process.wait(timeout=8)
    except subprocess.TimeoutExpired:
        process.kill()
