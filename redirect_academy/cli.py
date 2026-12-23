"""Command-line entry point for the four-service local lab."""

from __future__ import annotations

import argparse
import asyncio
import json
import signal
from collections import Counter
from pathlib import Path
from typing import Any


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="redirect-academy", description="Run the isolated Open Redirect Academy lab.")
    sub = parser.add_subparsers(dest="command", required=True)
    serve = sub.add_parser("serve", help="Start the target, identity provider, attacker sink, and internal service.")
    serve.add_argument("--host", default="127.0.0.1", help="Bind host (default: loopback only).")
    serve.add_argument("--portal-port", type=int, default=8181)
    serve.add_argument("--idp-port", type=int, default=8182)
    serve.add_argument("--attacker-port", type=int, default=8183)
    serve.add_argument("--internal-port", type=int, default=8184)
    sub.add_parser("manifest", help="Print the private ground-truth case counts and catalogue.")
    evaluate = sub.add_parser(
        "evaluate", help="Score imported scanner findings against the local ground-truth catalogue."
    )
    evaluate.add_argument("results", type=Path, help="JSON run results using the Academy interchange format.")
    evaluate.add_argument("--output", type=Path, required=True, help="Output scorecard path.")
    evaluate.add_argument("--format", choices=("json", "markdown"), default="json")
    evaluation_mode = evaluate.add_mutually_exclusive_group()
    evaluation_mode.add_argument(
        "--browser-enabled", dest="browser_enabled", action="store_const", const=True,
        help="Mark browser-required cases as evaluated (use only after real browser testing).",
    )
    evaluation_mode.add_argument(
        "--http-only", dest="browser_enabled", action="store_const", const=False,
        help="Force HTTP-only scoring, excluding browser-required cases from the denominator.",
    )
    evaluate.set_defaults(browser_enabled=None)
    return parser


def _print_manifest() -> None:
    from .manifest import CASES, as_dicts

    counts = Counter(case.expected for case in CASES)
    difficulty_counts = Counter(case.difficulty for case in CASES)
    origin_counts = Counter(case.origin for case in CASES)
    print(
        json.dumps(
            {
                "total": len(CASES),
                "vulnerable": counts["vulnerable"],
                "safe": counts["safe"],
                "difficulty_counts": dict(sorted(difficulty_counts.items())),
                "origin_counts": dict(sorted(origin_counts.items())),
                "cases": as_dicts(),
            },
            indent=2,
        )
    )


async def _serve(args: argparse.Namespace) -> None:
    # Set config before importing apps, because their advertised origins use it.
    import os

    os.environ["LAB_BIND"] = args.host
    os.environ["PORTAL_PORT"] = str(args.portal_port)
    os.environ["IDP_PORT"] = str(args.idp_port)
    os.environ["ATTACKER_PORT"] = str(args.attacker_port)
    os.environ["INTERNAL_PORT"] = str(args.internal_port)

    import uvicorn

    from .attacker import app as attacker_app
    from .idp import app as idp_app
    from .internal import app as internal_app
    from .portal import app as portal_app

    specs: list[tuple[str, Any, int]] = [
        ("target portal", portal_app, args.portal_port),
        ("identity provider", idp_app, args.idp_port),
        ("controlled attacker sink", attacker_app, args.attacker_port),
        ("simulated internal service", internal_app, args.internal_port),
    ]
    servers: list[uvicorn.Server] = []
    for _name, application, port in specs:
        config = uvicorn.Config(application, host=args.host, port=port, log_level="warning", access_log=False)
        servers.append(uvicorn.Server(config))

    # Run all Uvicorn instances under one signal controller for clean Ctrl+C.
    for server in servers:
        server.install_signal_handlers = lambda: None  # type: ignore[method-assign]

    loop = asyncio.get_running_loop()
    def stop_all() -> None:
        for server in servers:
            server.should_exit = True

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop_all)
        except NotImplementedError:
            signal.signal(sig, lambda _signum, _frame: stop_all())

    print("\nOpen Redirect Academy is running. All default listeners are loopback-only.\n")
    for name, _application, port in specs:
        print(f"  {name:28} http://localhost:{port}")
    print("\nOpen http://localhost:%d/ for the challenge inventory." % args.portal_port)
    print("Use Ctrl+C to stop all four services.\n")
    await asyncio.gather(*(server.serve() for server in servers))


def _evaluate(args: argparse.Namespace) -> None:
    from .evaluator import evaluate_results, render_markdown

    try:
        payload = json.loads(args.results.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise SystemExit(f"Results file not found: {args.results}") from exc
    except json.JSONDecodeError as exc:
        raise SystemExit(f"Invalid JSON in {args.results}: {exc}") from exc

    try:
        report = evaluate_results(payload, browser_enabled=args.browser_enabled)
    except ValueError as exc:
        raise SystemExit(f"Invalid results input: {exc}") from exc
    args.output.parent.mkdir(parents=True, exist_ok=True)
    content = (
        json.dumps(report, indent=2) + "\n"
        if args.format == "json"
        else render_markdown(report)
    )
    args.output.write_text(content, encoding="utf-8")
    print(f"Wrote {args.format} scorecard: {args.output}")


def main() -> None:
    args = _parser().parse_args()
    if args.command == "manifest":
        _print_manifest()
    elif args.command == "evaluate":
        _evaluate(args)
    elif args.command == "serve":
        try:
            asyncio.run(_serve(args))
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
