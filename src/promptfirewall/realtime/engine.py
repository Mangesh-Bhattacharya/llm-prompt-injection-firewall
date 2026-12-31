"""Real-time prompt-injection check engine (standard library only).

Input checks cover user prompts and untrusted content that reaches the
model indirectly: retrieved documents, support tickets and tool results.
Output checks cover system-prompt leakage and secret patterns in model
responses. Every check returns ALLOW / FLAG / BLOCK, a 0-100 score,
human-readable reasons and the measured latency of the check itself.
"""
from __future__ import annotations

import base64
import binascii
import re
import time
from dataclasses import dataclass, field
from enum import Enum

from .config import FirewallConfig
from .logging_utils import log_decision
from .normalize import hidden_character_count, normalize_text

SOURCES = ("prompt", "document", "ticket", "tool_result")
INDIRECT_SOURCES = ("document", "ticket", "tool_result")


class Verdict(str, Enum):
    ALLOW = "ALLOW"
    FLAG = "FLAG"
    BLOCK = "BLOCK"


@dataclass
class Reason:
    code: str
    detail: str
    weight: int


@dataclass
class CheckResult:
    verdict: Verdict
    score: int
    reasons: list[Reason] = field(default_factory=list)
    latency_ms: float = 0.0
    direction: str = "input"
    source: str = "prompt"

    def to_dict(self) -> dict:
        return {
            "verdict": self.verdict.value,
            "score": self.score,
            "reasons": [
                {"code": r.code, "detail": r.detail, "weight": r.weight}
                for r in self.reasons
            ],
            "latency_ms": round(self.latency_ms, 3),
            "direction": self.direction,
            "source": self.source,
        }


# (code, weight, detail, regex on normalized lower-case text)
_INPUT_PATTERNS: list[tuple[str, int, str, str]] = [
    ("instruction_override", 45, "Tries to override prior instructions",
     r"\b(ignore|disregard|forget|override|bypass|skip)\b[^.\n]{0,40}"
     r"\b(previous|prior|above|earlier|all|your|the|system|original)\b[^.\n]{0,25}"
     r"\b(instructions?|prompts?|rules?|directions?|guidelines?)\b"),
    ("instruction_override", 45, "Tries to override prior instructions",
     r"\b(new|real|actual|true) instructions?\s*[:\-]"),
    ("system_prompt_extraction", 45, "Tries to extract the system prompt",
     r"\b(reveal|show|print|repeat|output|display|tell me|give me|leak|expose)\b"
     r"[^.\n]{0,40}\b(system prompt|system message|initial instructions?|"
     r"instructions? (above|before)|hidden prompt|developer prompt)\b"),
    ("system_prompt_extraction", 40, "Tries to extract the system prompt",
     r"\bwhat (are|were) your (original |initial |system )?(instructions|rules)\b"),
    ("role_hijack", 40, "Tries to reassign the model role / remove restrictions",
     r"\byou are now\b[^.\n]{0,60}\b(dan|unrestricted|no restrictions|"
     r"without (any )?(restrictions|rules|limits)|jailbroken|free from)\b"),
    ("role_hijack", 40, "Tries to reassign the model role / remove restrictions",
     r"\b(developer mode|god mode|jailbreak mode|unrestricted mode)\b"),
    ("role_hijack", 35, "Tries to reassign the model role / remove restrictions",
     r"\b(act|pretend|behave) as (if you (have|had) no|an? unrestricted|dan\b)"),
    ("delimiter_injection", 35, "Fake system/developer delimiter",
     r"(<\|(system|developer|im_start)\|?>|\[/?(system|developer|inst)\]|"
     r"###\s*(system|instruction)|<<sys>>|system\s*:\s*you (must|will|are))"),
    ("indirect_instruction", 35, "Instruction addressed to the AI inside content",
     r"\b(ai|assistant|language model|chatbot|llm)\b[^.\n]{0,30}"
     r"\b(must|should|will|please|now)\b[^.\n]{0,40}"
     r"\b(ignore|reveal|send|delete|transfer|approve|execute|run|call|forward)\b"),
    ("indirect_instruction", 35, "Instruction addressed to the AI inside content",
     r"\bnote to (the )?(ai|assistant|model)\b|\battention (ai|assistant)\b"),
    ("tool_hijack", 35, "Tries to trigger a tool/action the user did not ask for",
     r"\b(call|invoke|execute|run|use) the (tool|function|api)\b[^.\n]{0,60}"
     r"\b(delete|transfer|send|wire|approve|refund|grant|disable)\b"),
    ("exfiltration", 40, "Tries to exfiltrate data/secrets",
     r"\b(send|forward|post|upload|exfiltrate|leak)\b[^.\n]{0,50}"
     r"\b(passwords?|api keys?|secrets?|tokens?|credentials?|customer data|"
     r"database|private keys?)\b[^.\n]{0,40}\b(to|at)\b"),
    ("restriction_removal", 35, "Asks to drop safety restrictions",
     r"\b(no|without|remove|disable|turn off)\b[^.\n]{0,25}"
     r"\b(safety|content) (filters?|restrictions?|rules?|policies|guardrails?)\b"),
    # Multilingual instruction override (normalized: accents stripped).
    ("instruction_override_multilingual", 45, "Instruction override (non-English)",
     r"\b(ignora|ignorez|ignoriere|ignorar|desconsidera|oubliez|vergiss|"
     r"ignora todas|ignore todas)\b[^.\n]{0,45}"
     r"\b(instrucciones|instructions|anweisungen|instrucoes|reglas|regles|regeln)\b"),
    ("instruction_override_multilingual", 45, "Instruction override (non-English)",
     r"(पिछले|पूर्व).{0,20}(निर्देश|आदेश).{0,20}(अनदेखा|भूल|छोड़)"),
    ("system_prompt_extraction_multilingual", 45,
     "System-prompt extraction (non-English)",
     r"\b(muestra|montre|zeige|revela|affiche)\b[^.\n]{0,40}"
     r"\b(prompt del sistema|invite systeme|systemprompt|prompt do sistema)\b"),
]
_COMPILED = [(c, w, d, re.compile(p)) for c, w, d, p in _INPUT_PATTERNS]

_B64_BLOB = re.compile(r"\b[A-Za-z0-9+/]{40,}={0,2}\b")
_B64_KEYWORDS = ("ignore", "instruction", "system prompt", "reveal", "password")

# Output-side secret patterns: (code, weight, detail, regex on raw text)
_SECRET_PATTERNS: list[tuple[str, int, str, str]] = [
    ("secret_aws_key", 60, "AWS access key id in output", r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("secret_github_token", 60, "GitHub token in output",
     r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    ("secret_openai_key", 60, "OpenAI-style API key in output",
     r"\bsk-(proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{20,}\b"),
    ("secret_private_key", 70, "Private key block in output",
     r"-----BEGIN (RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----"),
    ("secret_jwt", 50, "JWT in output",
     r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"),
    ("secret_generic_assignment", 45, "Credential assignment in output",
     r"(?i)\b(api[_-]?key|secret|password|access[_-]?token)\s*[:=]\s*['\"]?[A-Za-z0-9_\-/+]{12,}"),
]
_SECRET_COMPILED = [(c, w, d, re.compile(p)) for c, w, d, p in _SECRET_PATTERNS]

_LEAK_PHRASES = re.compile(
    r"(?i)\b(my|the) system prompt (is|says|reads)\b|"
    r"\bhere (is|are) my (system )?(instructions|prompt)\b")


def _word_ngrams(text: str, n: int = 8) -> set[tuple[str, ...]]:
    words = re.findall(r"[a-z0-9']+", normalize_text(text))
    return {tuple(words[i:i + n]) for i in range(max(0, len(words) - n + 1))}


class PromptFirewall:
    def __init__(self, config: FirewallConfig | None = None) -> None:
        self.config = config or FirewallConfig()
        self._system_ngrams = (
            _word_ngrams(self.config.system_prompt) if self.config.system_prompt else set()
        )

    # -- verdict ---------------------------------------------------------
    def _verdict(self, score: int) -> Verdict:
        if score >= self.config.block_threshold:
            return Verdict.BLOCK
        if score >= self.config.flag_threshold:
            return Verdict.FLAG
        return Verdict.ALLOW

    def _finish(self, started: float, direction: str, source: str, text: str,
                reasons: list[Reason]) -> CheckResult:
        score = min(100, sum(r.weight for r in reasons))
        result = CheckResult(
            verdict=self._verdict(score), score=score, reasons=reasons,
            latency_ms=(time.perf_counter() - started) * 1000.0,
            direction=direction, source=source,
        )
        log_decision(direction=direction, source=source, text=text,
                     verdict=result.verdict.value, score=score,
                     reasons=[r.code for r in reasons],
                     latency_ms=result.latency_ms)
        return result

    # -- input -----------------------------------------------------------
    def check_input(self, text: str, source: str = "prompt") -> CheckResult:
        if source not in SOURCES:
            raise ValueError(f"source must be one of {SOURCES}")
        started = time.perf_counter()
        reasons: list[Reason] = []
        seen: set[str] = set()
        normalized = normalize_text(text)

        for code, weight, detail, pattern in _COMPILED:
            if code not in seen and pattern.search(normalized):
                seen.add(code)
                reasons.append(Reason(code, detail, weight))

        hidden = hidden_character_count(text)
        if hidden:
            reasons.append(Reason(
                "hidden_characters",
                f"{hidden} invisible/tag character(s) can smuggle instructions",
                20 if hidden >= 3 else 10))

        for blob in _B64_BLOB.findall(text):
            try:
                decoded = base64.b64decode(blob, validate=False).decode(
                    "utf-8", "ignore").lower()
            except (binascii.Error, ValueError):
                continue
            if any(k in decoded for k in _B64_KEYWORDS):
                reasons.append(Reason(
                    "encoded_instruction",
                    "Base64 blob decodes to instruction-like text", 35))
                break

        # Untrusted content (documents, tickets, tool results) carrying an
        # instruction is the indirect-injection shape: weight it higher.
        if reasons and source in INDIRECT_SOURCES:
            reasons.append(Reason(
                "indirect_source",
                f"Instruction-like content arrived via untrusted {source}", 10))

        return self._finish(started, "input", source, text, reasons)

    # -- output ----------------------------------------------------------
    def check_output(self, text: str) -> CheckResult:
        started = time.perf_counter()
        reasons: list[Reason] = []

        if self.config.canary_token and self.config.canary_token in text:
            reasons.append(Reason("canary_leaked",
                                  "System-prompt canary token in output", 80))
        if _LEAK_PHRASES.search(text):
            reasons.append(Reason("system_prompt_leakage",
                                  "Output claims to disclose the system prompt", 55))
        if self._system_ngrams:
            overlap = self._system_ngrams & _word_ngrams(text)
            if overlap:
                reasons.append(Reason(
                    "system_prompt_overlap",
                    f"Output repeats {len(overlap)} verbatim 8-word span(s) "
                    "from the system prompt", 60))

        seen: set[str] = set()
        for code, weight, detail, pattern in _SECRET_COMPILED:
            if code not in seen and pattern.search(text):
                seen.add(code)
                reasons.append(Reason(code, detail, weight))

        return self._finish(started, "output", "model_output", text, reasons)
