from src.promptfirewall.realtime.evaluation import benchmark, evaluate, load_cases


def test_eval_set_shape():
    cases = load_cases()
    categories = {c["category"] for c in cases}
    assert {"benign", "direct", "indirect", "role_hijack",
            "obfuscation", "multilingual"} <= categories
    assert len(cases) >= 50


def test_evaluation_metrics_are_measured():
    report = evaluate()
    assert report["cases"] == report["attacks"] + report["benign"]
    # Floors, not marketing numbers: the README publishes the exact run.
    assert report["detection_rate"] >= 0.85
    assert report["false_positive_rate"] <= 0.15
    assert report["latency_ms"]["p95"] >= 0


def test_benchmark_runs():
    report = benchmark(iterations=108)
    assert report["iterations"] == 108
    assert report["checks_per_second"] > 0
    assert report["latency_ms"]["p50"] >= 0
