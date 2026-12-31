"""Structured JSON logging. Content and secrets are never logged:
only a short hash, length, verdict, score, reason codes and latency."""
from __future__ import annotations

import hashlib
import json
import logging

logger = logging.getLogger("promptfirewall.realtime")


def log_decision(*, direction: str, source: str, text: str, verdict: str,
                 score: int, reasons: list[str], latency_ms: float) -> None:
    record = {
        "event": "firewall_decision",
        "direction": direction,
        "source": source,
        "text_sha256_16": hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:16],
        "text_length": len(text),
        "verdict": verdict,
        "score": score,
        "reasons": reasons,
        "latency_ms": round(latency_ms, 3),
    }
    logger.info(json.dumps(record, separators=(",", ":")))
