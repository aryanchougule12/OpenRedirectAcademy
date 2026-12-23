"""Controlled local destination used to observe browser and HTTP redirect hits."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse

from .config import ATTACKER_ORIGIN

app = FastAPI(title="Open Redirect Academy – Controlled Sink", docs_url=None, redoc_url=None)
_EVENTS: list[dict[str, Any]] = []
_MAX_EVENTS = 500


def _record(request: Request) -> dict[str, Any]:
    event = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "method": request.method,
        "path": request.url.path,
        "query": dict(request.query_params),
        "source": request.client.host if request.client else "unknown",
        "user_agent": request.headers.get("user-agent", ""),
    }
    _EVENTS.append(event)
    if len(_EVENTS) > _MAX_EVENTS:
        del _EVENTS[: len(_EVENTS) - _MAX_EVENTS]
    return event


@app.get("/", response_class=HTMLResponse)
async def index(request: Request) -> str:
    _record(request)
    return f"""<!doctype html><html><head><meta charset="utf-8"><title>Local Attacker Sink</title></head>
<body><h1>Controlled attacker destination</h1><p>Local-only evidence sink: {ATTACKER_ORIGIN}</p>
<p>No credentials are collected. Requests are logged as synthetic navigation evidence.</p>
<p><a href="/events.json">View event log</a></p></body></html>"""


@app.get("/health")
async def health() -> dict[str, str]:
    return {"service": "attacker-sink", "status": "ok", "origin": ATTACKER_ORIGIN}


@app.get("/events.json")
async def events() -> dict[str, Any]:
    return {"count": len(_EVENTS), "events": list(_EVENTS)}


@app.post("/events/reset")
async def reset_events() -> dict[str, str]:
    _EVENTS.clear()
    return {"status": "cleared"}


@app.api_route("/{path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"])
async def collect(path: str, request: Request):
    event = _record(request)
    return JSONResponse({"message": "Request reached the controlled local sink", "event": event})
