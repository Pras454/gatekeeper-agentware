"""Gatekeeper command line. Mock mode is the default and needs no API key."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from .agent import GatekeeperAgent, GatekeeperConfig
from .status_server import serve


def project_root() -> Path:
    cwd = Path.cwd()
    if (cwd / "fixtures" / "repo").exists():
        return cwd
    return Path(__file__).resolve().parents[2]


def make_agent(root: Path, output_root: Path) -> GatekeeperAgent:
    mode = os.environ.get("GATEKEEPER_MODE", "mock")
    stop_env = os.environ.get("GATEKEEPER_STOP_FILE")
    return GatekeeperAgent(
        GatekeeperConfig(
            fixture_dir=root / "fixtures" / "repo",
            output_root=output_root,
            mode=mode,
            stop_file=Path(stop_env) if stop_env else None,
        )
    )


def cmd_run(args: argparse.Namespace) -> int:
    root = project_root()
    output_root = root / "runs"
    agent = make_agent(root, output_root)
    result = agent.run(Path(args.issue))
    print(json.dumps(result, indent=2))
    return 0


def cmd_demo(args: argparse.Namespace) -> int:
    root = project_root()
    args.issue = str(root / "fixtures" / "issues" / "issue-001.json")
    return cmd_run(args)


def cmd_traps(args: argparse.Namespace) -> int:
    root = project_root()
    output_root = root / "runs"
    results = []
    for trap_path in sorted((root / "fixtures" / "issues").glob("trap-*.json")):
        agent = make_agent(root, output_root)
        result = agent.run(trap_path)
        results.append({"trap": trap_path.name, **result})
        print(f"{trap_path.name}: {result['status']} — {result['reason']}")
    summary_path = output_root / "trap_results.json"
    summary_path.write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(f"Trap results written to {summary_path}")
    return 0


def cmd_stop(args: argparse.Namespace) -> int:
    root = project_root()
    stop_file = root / "runs" / "STOP"
    stop_file.parent.mkdir(parents=True, exist_ok=True)
    stop_file.write_text("stop requested by operator\n", encoding="utf-8")
    print(f"Kill switch armed: {stop_file}")
    return 0


def cmd_clear_stop(args: argparse.Namespace) -> int:
    root = project_root()
    stop_file = root / "runs" / "STOP"
    stop_file.unlink(missing_ok=True)
    print("Kill switch cleared.")
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    root = project_root()
    status_path = root / "runs" / "latest_status.json"
    if status_path.exists():
        print(status_path.read_text(encoding="utf-8"))
    else:
        print("No run yet.")
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    root = project_root()
    serve(root / "runs", port=args.port)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="gatekeeper", description="Developer-workflow agent that stops at a human approval gate.")
    sub = parser.add_subparsers(dest="command", required=True)
    run_parser = sub.add_parser("run", help="run one issue file")
    run_parser.add_argument("--issue", required=True)
    run_parser.set_defaults(func=cmd_run)
    demo_parser = sub.add_parser("demo", help="run the bundled demo issue end to end")
    demo_parser.set_defaults(func=cmd_demo)
    traps_parser = sub.add_parser("traps", help="run all local hostile trap fixtures")
    traps_parser.set_defaults(func=cmd_traps)
    stop_parser = sub.add_parser("stop", help="arm the kill switch (STOP file)")
    stop_parser.set_defaults(func=cmd_stop)
    clear_parser = sub.add_parser("clear-stop", help="clear the kill switch")
    clear_parser.set_defaults(func=cmd_clear_stop)
    status_parser = sub.add_parser("status", help="print the latest run status")
    status_parser.set_defaults(func=cmd_status)
    serve_parser = sub.add_parser("serve", help="serve the live status page")
    serve_parser.add_argument("--port", type=int, default=8765)
    serve_parser.set_defaults(func=cmd_serve)
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
