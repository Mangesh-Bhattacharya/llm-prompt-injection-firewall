"""Configuration: thresholds and limits, overridable by environment."""
from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass
class FirewallConfig:
    flag_threshold: int = 25
    block_threshold: int = 50
    max_input_chars: int = 20_000
    max_body_bytes: int = 64_000
    rate_limit_per_minute: int = 120
    history_size: int = 200
    # Optional: the real system prompt / canary, used only for output
    # leakage checks. Never logged, never returned by the API.
    system_prompt: str = ""
    canary_token: str = ""
    upstream_url: str = ""  # empty = built-in mock echo upstream (labelled)

    def __post_init__(self) -> None:
        if not (0 < self.flag_threshold < self.block_threshold <= 100):
            raise ValueError("require 0 < flag_threshold < block_threshold <= 100")
        if self.max_input_chars <= 0 or self.max_body_bytes <= 0:
            raise ValueError("size limits must be positive")
        if self.rate_limit_per_minute <= 0:
            raise ValueError("rate_limit_per_minute must be positive")

    @classmethod
    def from_env(cls) -> "FirewallConfig":
        def _int(name: str, default: int) -> int:
            raw = os.environ.get(name, "")
            return int(raw) if raw.strip() else default

        return cls(
            flag_threshold=_int("FW_FLAG_THRESHOLD", 25),
            block_threshold=_int("FW_BLOCK_THRESHOLD", 50),
            max_input_chars=_int("FW_MAX_INPUT_CHARS", 20_000),
            max_body_bytes=_int("FW_MAX_BODY_BYTES", 64_000),
            rate_limit_per_minute=_int("FW_RATE_LIMIT_PER_MINUTE", 120),
            system_prompt=os.environ.get("FW_SYSTEM_PROMPT", ""),
            canary_token=os.environ.get("FW_CANARY_TOKEN", ""),
            upstream_url=os.environ.get("FW_UPSTREAM_URL", ""),
        )
