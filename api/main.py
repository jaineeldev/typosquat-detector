"""
FastAPI app exposing the typosquat scanner as a single POST endpoint, plus a
minimal static single-page frontend served from the same process so the whole
thing deploys as one service (e.g. `uvicorn api.main:app`).
"""

from __future__ import annotations

import sys
import threading
import webbrowser
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

FROZEN = getattr(sys, "frozen", False)

if FROZEN:
    # Running as a PyInstaller-built exe: everything (including core/) is
    # bundled and importable as-is, and bundled data files are unpacked to
    # sys._MEIPASS at runtime.
    BASE_DIR = Path(getattr(sys, "_MEIPASS", Path(sys.executable).resolve().parent))
else:
    # Running from source: add the repo root to sys.path so `core` is
    # importable whether this file is launched directly or via uvicorn.
    BASE_DIR = Path(__file__).resolve().parent.parent
    sys.path.insert(0, str(BASE_DIR))

from core.scanner import scan  # noqa: E402

STATIC_DIR = BASE_DIR / "static" if FROZEN else Path(__file__).resolve().parent / "static"
HOST = "127.0.0.1"
PORT = 8000
# A full scan is network-bound (WHOIS/DNS/HTTP per candidate) and can take
# several minutes for 100+ candidates, which risks tripping proxy/serverless
# request timeouts. Default to a size that comfortably finishes in well
# under a minute; callers who want a deeper scan can raise `limit` up to
# MAX_CANDIDATES explicitly (best run via the CLI for large scans).
DEFAULT_LIMIT = 60
MAX_CANDIDATES = 300  # hard cap to keep a single web request bounded

app = FastAPI(title="Typosquat / Phishing Domain Detector", version="1.0.0")


class ScanRequest(BaseModel):
    domain: str = Field(..., description="Target domain, e.g. example.com")
    brand: str = Field("", description="Brand name (reserved for future use)")
    limit: int | None = Field(None, ge=1, le=MAX_CANDIDATES, description="Cap candidates checked")


class ScanResponse(BaseModel):
    domain: str
    brand: str
    total_candidates: int
    results: list[dict]


@app.post("/api/scan", response_model=ScanResponse)
def run_scan(req: ScanRequest):
    domain = req.domain.strip().lower()
    if not domain or "." not in domain:
        raise HTTPException(status_code=400, detail="Please provide a valid domain, e.g. example.com")

    limit = req.limit or DEFAULT_LIMIT
    try:
        results = scan(domain, brand=req.brand, limit=limit, max_workers=16)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:  # noqa: BLE001
        raise HTTPException(status_code=500, detail=f"Scan failed: {e}")

    return ScanResponse(
        domain=domain,
        brand=req.brand,
        total_candidates=len(results),
        results=[r.to_dict() for r in results],
    )


@app.get("/")
def index():
    return FileResponse(STATIC_DIR / "index.html")


app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


def _open_browser():
    webbrowser.open(f"http://{HOST}:{PORT}")


if __name__ == "__main__":
    import uvicorn

    # Open the browser shortly after the server starts accepting connections,
    # so double-clicking this (or the packaged .exe) just works with no URL
    # to type or paste.
    threading.Timer(1.25, _open_browser).start()
    uvicorn.run(app, host=HOST, port=PORT)
