# Contributing

Add a labelled case to `data/eval_set.jsonl` for every new pattern, run
`PYTHONPATH=src python -m pytest tests -q` and the `eval` CLI, and report
the measured detection / false-positive change in your PR. No fake metrics.
