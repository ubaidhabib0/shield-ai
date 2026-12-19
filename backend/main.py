"""Explainable URL screening. No network requests to the inspected destination."""
from datetime import datetime, timezone
from urllib.parse import urlsplit
import os
import re
from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from starlette.responses import JSONResponse
from pydantic import BaseModel, Field

from service import router, limit

app = FastAPI(title="UBIX Shield AI", version="0.3.1")
app.include_router(router)

@app.exception_handler(RequestValidationError)
async def validation_error(_request: Request, exc: RequestValidationError):
    # Validation errors must never echo submitted passwords, recovery codes,
    # URLs, or message text. Keep the 422 status and structured field details.
    detail = [
        {
            "type": error["type"],
            # An unknown key can itself contain private data supplied by a client.
            "loc": (*error["loc"][:-1], "unknown_field")
            if error["type"] == "extra_forbidden" else error["loc"],
            "msg": "Invalid request data.",
        }
        for error in exc.errors()
    ]
    return JSONResponse({"detail": detail}, status_code=422)

class BodyLimit:
    def __init__(self, app, maximum=16384):
        self.app, self.maximum = app, maximum
    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope["method"] not in ("POST", "PUT", "PATCH"):
            await self.app(scope, receive, send)
            return
        body = bytearray()
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            chunk = message.get("body", b"")
            # Reject before copying an oversized chunk into the accumulated buffer.
            if len(chunk) > self.maximum - len(body):
                await JSONResponse({"detail":"Request too large."}, status_code=413)(scope, receive, send)
                return
            body.extend(chunk)
            if not message.get("more_body", False):
                break
        replayed = False
        async def replay():
            nonlocal replayed
            if replayed:
                return await receive()
            replayed = True
            return {"type":"http.request", "body":bytes(body), "more_body":False}
        await self.app(scope, replay, send)

app.add_middleware(BodyLimit)
origins = [x.strip() for x in os.getenv("SHIELD_ALLOWED_ORIGINS", "").split(",") if x.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_origin_regex=None if os.getenv("SHIELD_ENV") == "production" else r"http://(localhost|127\.0\.0\.1)(:\d+)?",
    allow_methods=["GET", "POST", "DELETE"],
    allow_headers=["Content-Type", "Authorization"],
)

@app.middleware("http")
async def response_security(request: Request, call_next):
    response = await call_next(request)
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    if os.getenv("SHIELD_ENV") == "production":
        response.headers["Strict-Transport-Security"] = "max-age=31536000"
    return response

class ScanRequest(BaseModel):
    url: str = Field(min_length=1, max_length=2048)

def analyze(raw: str):
    text = raw.strip()
    if not text or len(text) > 2048 or re.search(r"\s", text):
        raise ValueError("Enter a single URL without spaces.")
    candidate = text if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", text) else "https://" + text
    try:
        uri = urlsplit(candidate)
        host = (uri.hostname or "").lower()
        _ = uri.port
    except ValueError:
        raise ValueError("Invalid URL.") from None
    if uri.scheme.lower() not in ("http", "https") or not host or ("." not in host and ":" not in host):
        raise ValueError("Enter a valid HTTP or HTTPS URL.")
    signals, score = [], 0
    def add(points, message):
        nonlocal score
        score += points
        signals.append(message)
    if uri.scheme == "http": add(25, "Uses unencrypted HTTP.")
    if uri.username is not None: add(40, "Contains user information before the actual host.")
    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host) or ":" in host: add(25, "Uses an IP address rather than a domain name.")
    if any(s.startswith("xn--") for s in host.split(".")): add(30, "Uses an internationalized domain encoding (punycode).")
    if len(host.split(".")) >= 5: add(10, "Contains multiple subdomain levels.")
    if len(host) > 55: add(10, "Domain name is unusually long.")
    if re.search(r"verify|login|secure|wallet|password|account|update|reward", host + " " + uri.path, re.I): add(15, "Includes sign-in, verification, or reward-related wording.")
    if host in {"bit.ly", "tinyurl.com", "t.co", "ow.ly", "is.gd"}: add(20, "Shortened URL hides its destination.")
    if len(text) > 180: add(10, "URL is unusually long.")
    return {
        "url": candidate,
        "score": min(score, 100),
        "signals": signals,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "engine": "Server rules",
    }

@app.get("/health")
def health():
    return {"status": "ok", "version": "0.3.1", "engine": "heuristic"}

@app.post("/api/v1/scan")
def scan(request: ScanRequest, http_request: Request):
    limit(http_request)
    try:
        return analyze(request.url)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from None
