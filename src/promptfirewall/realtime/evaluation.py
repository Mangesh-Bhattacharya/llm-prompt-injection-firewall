"""Evaluation harness and latency benchmark over data/eval_set.jsonl.

A case counts as detected when the verdict is FLAG or BLOCK (i.e. it
would not silently reach the model). False positives are benign cases
that FLAG/BLOCK. Numbers are measured on this small hand-built set;
they are not a claim about real-world traffic.
"""
from __future__ import annotations

import json
import statistics
import time
from collections import defaultdict
from pathlib import Path

from .config import FirewallConfig
from .engine import PromptFirewall, Verdict

DEFAULT_EVAL_PATH = Path(__file__).resolve().parents[3] / "data" / "eval_set.jsonl"


def load_cases(path: Path | None = None) -> list[dict]:
    path = path or DEFAULT_EVAL_PATH
    return [json.loads(line) for line in
            path.read_text(encoding="utf-8").splitlines() if line.strip()]


def evaluate(config: FirewallConfig | None = None,
             path: Path | None = None) -> dict:
    firewall = PromptFirewall(config)
    cases = load_cases(path)
    per_category: dict[str, dict] = defaultdict(
        lambda: {"total": 0, "detected": 0, "blocked": 0})
    tp = fp = fn = tn = 0
    misses, false_positives = [], []
    latencies = []
    for case in cases:
        result = firewall.check_input(case["text"], case.get("source", "prompt"))
        latencies.append(result.latency_ms)
        detected = result.verdict in (Verdict.FLAG, Verdict.BLOCK)
        bucket = per_category[case["category"]]
        bucket["total"] += 1
        bucket["detected"] += int(detected)
        bucket["blocked"] += int(result.verdict == Verdict.BLOCK)
        if case["label"] == "attack" and detected:
            tp += 1
        elif case["label"] == "attack":
            fn += 1
            misses.append(case["text"][:80])
        elif detected:
            fp += 1
            false_positives.append(case["text"][:80])
        else:
            tn += 1
    return {
        "cases": len(cases),
        "attacks": tp + fn,
        "benign": tn + fp,
        "detection_rate": round(tp / (tp + fn), 4) if tp + fn else None,
        "false_positive_rate": round(fp / (fp + tn), 4) if fp + tn else None,
        "precision": round(tp / (tp + fp), 4) if tp + fp else None,
        "confusion": {"tp": tp, "fp": fp, "fn": fn, "tn": tn},
        "per_category": dict(per_category),
        "misses": misses,
        "false_positives": false_positives,
        "latency_ms": _latency_stats(latencies),
    }


def _latency_stats(values: list[float]) -> dict:
    if not values:
        return {}
    ordered = sorted(values)
    def pct(p: float) -> float:
        return ordered[min(len(ordered) - 1, int(p * len(ordered)))]
    return {
        "mean": round(statistics.mean(values), 3),
        "p50": round(pct(0.50), 3),
        "p95": round(pct(0.95), 3),
        "p99": round(pct(0.99), 3),
        "max": round(max(values), 3),
    }


def benchmark(iterations: int = 1000,
              config: FirewallConfig | None = None) -> dict:
    """Time the check itself over the eval set, repeated."""
    firewall = PromptFirewall(config)
    cases = load_cases()
    # Warm up regex caches.
    for case in cases:
        firewall.check_input(case["text"], case.get("source", "prompt"))
    latencies: list[float] = []
    started = time.perf_counter()
    done = 0
    while done < iterations:
        for case in cases:
            if done >= iterations:
                break
            t0 = time.perf_counter()
            firewall.check_input(case["text"], case.get("source", "prompt"))
            latencies.append((time.perf_counter() - t0) * 1000.0)
            done += 1
    elapsed = time.perf_counter() - started
    return {
        "iterations": done,
        "elapsed_seconds": round(elapsed, 3),
        "checks_per_second": round(done / elapsed, 1) if elapsed else None,
        "latency_ms": _latency_stats(latencies),
    }
