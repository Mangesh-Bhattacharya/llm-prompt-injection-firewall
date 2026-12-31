"""CLI: check / eval / bench / serve."""
from __future__ import annotations

import argparse
import json
import sys

from .config import FirewallConfig
from .engine import SOURCES, PromptFirewall, Verdict
from .evaluation import benchmark, evaluate


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python cli.py",
                                     description="LLM Prompt-Injection Firewall - "
                                     "Real-Time (check / eval / bench / serve)")
    sub = parser.add_subparsers(dest="command", required=True)

    p_check = sub.add_parser("check", help="check one input or output text")
    p_check.add_argument("text")
    p_check.add_argument("--source", choices=SOURCES, default="prompt")
    p_check.add_argument("--output", action="store_true",
                         help="run output (leakage/secret) checks instead")
    p_check.add_argument("--fail-on-block", action="store_true",
                         help="exit 2 when verdict is BLOCK (CI gate)")

    sub.add_parser("eval", help="run the labelled evaluation set")
    p_bench = sub.add_parser("bench", help="latency benchmark")
    p_bench.add_argument("--iterations", type=int, default=1000)
    p_serve = sub.add_parser("serve", help="run the FastAPI service + dashboard")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8000)

    args = parser.parse_args(argv)
    config = FirewallConfig.from_env()

    if args.command == "check":
        firewall = PromptFirewall(config)
        result = (firewall.check_output(args.text) if args.output
                  else firewall.check_input(args.text, args.source))
        print(json.dumps(result.to_dict(), indent=2))
        return 2 if args.fail_on_block and result.verdict == Verdict.BLOCK else 0
    if args.command == "eval":
        print(json.dumps(evaluate(config), indent=2))
        return 0
    if args.command == "bench":
        print(json.dumps(benchmark(args.iterations, config), indent=2))
        return 0
    if args.command == "serve":
        import uvicorn

        from .app import create_app
        uvicorn.run(create_app(config), host=args.host, port=args.port)
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
