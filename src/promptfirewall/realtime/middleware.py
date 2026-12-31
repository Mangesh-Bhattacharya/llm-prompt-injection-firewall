"""Drop-in ASGI middleware: put the firewall in front of your own
FastAPI/Starlette chat endpoint without changing its handler.

    app.add_middleware(PromptFirewallMiddleware, config=FirewallConfig())

It inspects JSON bodies on the configured paths: a top-level "text"
field, or chat "messages" (tool-role messages are checked as
tool_result, others as prompt). BLOCK -> 403 before your handler runs.
FLAG -> request proceeds with X-Firewall-Verdict: FLAG. Every response
carries X-Firewall-Verdict / X-Firewall-Score / X-Firewall-Latency-Ms.
"""
from __future__ import annotations

import json

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse

from .config import FirewallConfig
from .engine import PromptFirewall, Verdict


class PromptFirewallMiddleware(BaseHTTPMiddleware):
    def __init__(self, app, config: FirewallConfig | None = None,
                 paths: tuple[str, ...] = ("/chat", "/v1/chat", "/v1/proxy/chat")):
        super().__init__(app)
        self.config = config or FirewallConfig.from_env()
        self.firewall = PromptFirewall(self.config)
        self.paths = paths

    async def dispatch(self, request: Request, call_next):
        if request.method != "POST" or request.url.path not in self.paths:
            return await call_next(request)
        body = await request.body()
        if len(body) > self.config.max_body_bytes:
            return JSONResponse(status_code=413, content={
                "detail": f"body exceeds {self.config.max_body_bytes} bytes"})
        try:
            payload = json.loads(body or b"{}")
        except (json.JSONDecodeError, UnicodeDecodeError):
            return await call_next(request)  # let the app validate

        texts: list[tuple[str, str]] = []
        if isinstance(payload.get("text"), str):
            texts.append((payload["text"], payload.get("source", "prompt")))
        for message in payload.get("messages", []) or []:
            if isinstance(message, dict) and isinstance(message.get("content"), str) \
                    and message.get("role") != "system":
                source = message.get("source") or (
                    "tool_result" if message.get("role") == "tool" else "prompt")
                texts.append((message["content"], source))

        worst, worst_score, latency = Verdict.ALLOW, 0, 0.0
        checks = []
        for text, source in texts:
            if source not in ("prompt", "document", "ticket", "tool_result"):
                source = "prompt"
            result = self.firewall.check_input(text, source)
            checks.append(result.to_dict())
            latency += result.latency_ms
            worst_score = max(worst_score, result.score)
            if result.verdict == Verdict.BLOCK:
                worst = Verdict.BLOCK
            elif result.verdict == Verdict.FLAG and worst == Verdict.ALLOW:
                worst = Verdict.FLAG

        if worst == Verdict.BLOCK:
            return JSONResponse(status_code=403, content={
                "detail": "blocked by prompt firewall before model call",
                "verdict": "BLOCK", "input_checks": checks})

        async def receive():
            return {"type": "http.request", "body": body, "more_body": False}

        request = Request(request.scope, receive)
        response = await call_next(request)
        response.headers["X-Firewall-Verdict"] = worst.value
        response.headers["X-Firewall-Score"] = str(worst_score)
        response.headers["X-Firewall-Latency-Ms"] = f"{latency:.3f}"
        return response
