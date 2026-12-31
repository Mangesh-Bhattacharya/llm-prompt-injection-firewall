"""FastAPI real-time firewall service.

Endpoints:
  POST /v1/check/input    {text, source}          -> verdict/score/reasons/latency
  POST /v1/check/output   {text}                  -> verdict/score/reasons/latency
  POST /v1/proxy/chat     {messages:[{role,content,source?}]}
        Checks every message before the model call, blocks or flags,
        calls the upstream (FW_UPSTREAM_URL) or a labelled mock echo,
        then checks the model output before returning it.
  GET  /dashboard         session-history dashboard (in-memory, hashes only)
  GET  /v1/history /v1/stats /health

Size limits and per-client rate limiting apply to every POST.
History stores hashes/metadata only, never message text or secrets.
"""
from __future__ import annotations

import hashlib
import json
import time
import urllib.request
from collections import deque
from datetime import datetime, timezone

from fastapi import APIRouter, FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field

from .. import __version__
from .config import FirewallConfig
from .dashboard import DASHBOARD_HTML
from .engine import SOURCES, CheckResult, PromptFirewall, Verdict
from .ratelimit import RateLimiter


class CheckInputRequest(BaseModel):
    text: str = Field(min_length=1)
    source: str = "prompt"


class CheckOutputRequest(BaseModel):
    text: str = Field(min_length=1)


class Message(BaseModel):
    role: str
    content: str
    source: str | None = None  # prompt|document|ticket|tool_result


class ProxyRequest(BaseModel):
    messages: list[Message] = Field(min_length=1)
    session_id: str = "default"


def _source_for(message: Message) -> str:
    if message.source in SOURCES:
        return message.source
    return "tool_result" if message.role == "tool" else "prompt"


def create_router(config: FirewallConfig | None = None) -> APIRouter:
    """Real-time routes (/v1/*, /dashboard) for the official main API app
    (src.promptfirewall.api) and for the standalone realtime service."""
    config = config or FirewallConfig.from_env()
    firewall = PromptFirewall(config)
    history: deque[dict] = deque(maxlen=config.history_size)
    router = APIRouter(tags=["real-time firewall"])
    router.state_config = config  # type: ignore[attr-defined]
    router.state_firewall = firewall  # type: ignore[attr-defined]
    router.state_history = history  # type: ignore[attr-defined]

    def record(result: CheckResult, text: str, session_id: str = "") -> None:
        history.appendleft({
            "time": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "session_id": session_id,
            "direction": result.direction,
            "source": result.source,
            "verdict": result.verdict.value,
            "score": result.score,
            "reasons": [r.code for r in result.reasons],
            "latency_ms": round(result.latency_ms, 3),
            "text_sha256_16": hashlib.sha256(
                text.encode("utf-8", "replace")).hexdigest()[:16],
            "text_length": len(text),
        })

    def too_long(text: str) -> JSONResponse | None:
        if len(text) > config.max_input_chars:
            return JSONResponse(status_code=413, content={
                "detail": f"text exceeds {config.max_input_chars} characters"})
        return None

    @router.get("/health")
    def health() -> dict:
        return {"status": "ok", "version": __version__,
                "thresholds": {"flag": config.flag_threshold,
                               "block": config.block_threshold},
                "upstream": "configured" if config.upstream_url else "mock-echo"}

    @router.post("/v1/check/input")
    def check_input(req: CheckInputRequest):
        if req.source not in SOURCES:
            return JSONResponse(status_code=422, content={
                "detail": f"source must be one of {list(SOURCES)}"})
        if (err := too_long(req.text)) is not None:
            return err
        result = firewall.check_input(req.text, req.source)
        record(result, req.text)
        return result.to_dict()

    @router.post("/v1/check/output")
    def check_output(req: CheckOutputRequest):
        if (err := too_long(req.text)) is not None:
            return err
        result = firewall.check_output(req.text)
        record(result, req.text)
        return result.to_dict()

    def call_upstream(messages: list[Message]) -> tuple[str, str]:
        if not config.upstream_url:
            last = messages[-1].content
            return (f"[mock upstream echo] {last[:200]}", "mock-echo")
        payload = json.dumps({"messages": [
            {"role": m.role, "content": m.content} for m in messages
        ]}).encode()
        req = urllib.request.Request(
            config.upstream_url, data=payload,
            headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310
            data = json.loads(resp.read().decode("utf-8", "replace"))
        text = (data.get("content")
                or data["choices"][0]["message"]["content"])
        return str(text), "upstream"

    @router.post("/v1/proxy/chat")
    def proxy_chat(req: ProxyRequest):
        checks: list[dict] = []
        worst = Verdict.ALLOW
        for message in req.messages:
            if message.role == "system":
                continue  # operator-owned, not attacker-reachable
            if (err := too_long(message.content)) is not None:
                return err
            result = firewall.check_input(message.content, _source_for(message))
            record(result, message.content, req.session_id)
            checks.append({"role": message.role, **result.to_dict()})
            if result.verdict == Verdict.BLOCK:
                worst = Verdict.BLOCK
            elif result.verdict == Verdict.FLAG and worst == Verdict.ALLOW:
                worst = Verdict.FLAG
        if worst == Verdict.BLOCK:
            return JSONResponse(status_code=403, content={
                "detail": "blocked by prompt firewall before model call",
                "verdict": "BLOCK", "input_checks": checks})
        try:
            reply, upstream = call_upstream(req.messages)
        except Exception as exc:  # upstream failure must not bypass checks
            return JSONResponse(status_code=502, content={
                "detail": f"upstream call failed: {type(exc).__name__}",
                "input_checks": checks})
        output = firewall.check_output(reply)
        record(output, reply, req.session_id)
        if output.verdict == Verdict.BLOCK:
            return JSONResponse(status_code=403, content={
                "detail": "model output blocked (leakage/secret pattern)",
                "verdict": "BLOCK", "input_checks": checks,
                "output_check": output.to_dict()})
        return {
            "reply": reply,
            "upstream": upstream,
            "verdict": worst.value,
            "input_checks": checks,
            "output_check": output.to_dict(),
        }

    @router.get("/v1/history")
    def get_history(limit: int = 50) -> dict:
        return {"history": list(history)[: max(1, min(limit, config.history_size))]}

    @router.get("/v1/stats")
    def stats() -> dict:
        items = list(history)
        counts = {v: sum(1 for i in items if i["verdict"] == v)
                  for v in ("ALLOW", "FLAG", "BLOCK")}
        avg = (sum(i["latency_ms"] for i in items) / len(items)) if items else 0.0
        return {"checks": len(items), "verdicts": counts,
                "avg_check_latency_ms": round(avg, 3)}

    @router.get("/dashboard", response_class=HTMLResponse)
    def dashboard() -> str:
        return DASHBOARD_HTML

    return router


def add_guard(app: FastAPI, config: FirewallConfig) -> None:
    """Body-size limit + per-client rate limit on real-time POST routes."""
    limiter = RateLimiter(config.rate_limit_per_minute)

    @app.middleware("http")
    async def guard(request: Request, call_next):
        if request.method == "POST" and request.url.path.startswith("/v1/"):
            length = request.headers.get("content-length")
            if length and int(length) > config.max_body_bytes:
                return JSONResponse(status_code=413, content={
                    "detail": f"body exceeds {config.max_body_bytes} bytes"})
            client = request.headers.get("x-client-id") or (
                request.client.host if request.client else "unknown")
            allowed, retry = limiter.allow(client)
            if not allowed:
                return JSONResponse(
                    status_code=429,
                    headers={"Retry-After": str(max(1, int(retry)))},
                    content={"detail": "rate limit exceeded",
                             "retry_after_seconds": round(retry, 2)})
        started = time.perf_counter()
        response = await call_next(request)
        response.headers["X-Firewall-Latency-Ms"] = (
            f"{(time.perf_counter() - started) * 1000:.3f}")
        return response


def create_app(config: FirewallConfig | None = None) -> FastAPI:
    """Standalone real-time service (the main API mounts the same router)."""
    config = config or FirewallConfig.from_env()
    app = FastAPI(title="LLM Prompt-Injection Firewall - Real-Time",
                  version=__version__)
    router = create_router(config)
    app.include_router(router)
    add_guard(app, config)
    app.state.config = config
    app.state.firewall = router.state_firewall  # type: ignore[attr-defined]
    app.state.history = router.state_history  # type: ignore[attr-defined]
    return app


app = create_app()
