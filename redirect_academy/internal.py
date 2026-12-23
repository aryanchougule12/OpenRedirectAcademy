"""Synthetic internal service for the redirect-following fetch-chain exercise."""

from fastapi import FastAPI

from .config import INTERNAL_ORIGIN

app = FastAPI(title="Open Redirect Academy – Simulated Internal Service", docs_url=None, redoc_url=None)


@app.get("/")
async def index() -> dict[str, str]:
    return {"service": "simulated internal application", "status": "ok"}


@app.get("/health")
async def health() -> dict[str, str]:
    return {"service": "internal", "status": "ok", "origin": INTERNAL_ORIGIN}


@app.get("/admin/preview")
async def admin_preview() -> dict[str, str]:
    return {
        "resource": "synthetic-admin-preview",
        "classification": "LAB_ONLY",
        "message": "A controlled internal endpoint was reached through a redirect-following fetch.",
        "marker": "ACADEMY_INTERNAL_DEMO_MARKER",
    }
