"""Cross-platform developer workflow helper for SentinelCI (Windows/Linux/macOS)."""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

LINT_TARGETS = [
    "app",
    "sentinelci_core",
    "worker",
    "alembic",
    "tests/unit",
    "tests/integration",
    "tests/security",
    "tests/load",
    "report.py",
    "scripts/verify_localstack.py",
    "scripts/build_pipeline_result.py",
    "scripts/discord_notify.py",
    "scripts/backup_db.py",
    "scripts/smoke_deploy.py",
    "scripts/seed_demo.py",
    "scripts/dev.py",
]


def _resolve_python() -> str:
    candidates = [
        REPO_ROOT / ".venv" / "Scripts" / "python.exe",
        REPO_ROOT / ".venv" / "bin" / "python",
    ]
    for path in candidates:
        if path.exists():
            return str(path)
    return sys.executable


def _run(cmd: list[str]) -> int:
    print(f"+ {' '.join(cmd)}", flush=True)
    proc = subprocess.run(cmd, cwd=str(REPO_ROOT), check=False)
    return proc.returncode


def cmd_lint(_args: argparse.Namespace) -> int:
    py = _resolve_python()
    return _run([py, "-m", "flake8", "--jobs=1", *LINT_TARGETS])


def cmd_js_check(_args: argparse.Namespace) -> int:
    node = shutil.which("node")
    if not node:
        print("Node.js not found on PATH; skipping dashboard JS syntax check.")
        return 0
    return _run([node, "--check", "app/dashboard/app.js"])


def cmd_test(args: argparse.Namespace) -> int:
    py = _resolve_python()
    cmd = [
        py,
        "-m",
        "pytest",
        "--cov=app",
        "--cov=sentinelci_core",
        "--cov=worker",
        "--cov-report=term-missing",
        "--cov-fail-under=85",
        "app",
        "tests/unit",
        "tests/integration",
        "tests/security",
        "tests/load",
    ]
    if args.pytest_args:
        cmd.extend(args.pytest_args)
    return _run(cmd)


def cmd_migrate(_args: argparse.Namespace) -> int:
    py = _resolve_python()
    return _run([py, "-m", "alembic", "upgrade", "head"])


def cmd_run(args: argparse.Namespace) -> int:
    py = _resolve_python()
    return _run(
        [
            py,
            "-m",
            "uvicorn",
            "app.main:app",
            "--host",
            args.host,
            "--port",
            str(args.port),
            *(["--reload"] if args.reload else []),
        ]
    )


def cmd_worker(_args: argparse.Namespace) -> int:
    py = _resolve_python()
    return _run([py, "-m", "worker.agent"])


def cmd_check(args: argparse.Namespace) -> int:
    for fn in (cmd_lint, cmd_js_check, cmd_test):
        rc = fn(args)
        if rc != 0:
            return rc
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="scripts/dev.py",
        description="Cross-platform SentinelCI developer helper.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("lint", help="Run flake8 across backend, core, worker, scripts.")
    sub.add_parser("js-check", help="Validate dashboard JavaScript syntax with Node.")

    test_p = sub.add_parser("test", help="Run pytest suite with coverage.")
    test_p.add_argument("pytest_args", nargs="*", help="Extra arguments passed to pytest.")

    check_p = sub.add_parser("check", help="Run lint, js-check, and pytest.")
    check_p.add_argument("pytest_args", nargs="*", help="Extra arguments passed to pytest.")

    sub.add_parser("migrate", help="Apply Alembic migrations to head.")

    run_p = sub.add_parser("run", help="Run FastAPI control plane locally.")
    run_p.add_argument("--host", default="127.0.0.1")
    run_p.add_argument("--port", type=int, default=8000)
    run_p.add_argument("--reload", action="store_true")

    sub.add_parser("worker", help="Run pull-only SentinelCI worker agent.")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    dispatch = {
        "lint": cmd_lint,
        "js-check": cmd_js_check,
        "test": cmd_test,
        "check": cmd_check,
        "migrate": cmd_migrate,
        "run": cmd_run,
        "worker": cmd_worker,
    }
    return dispatch[args.command](args)


if __name__ == "__main__":
    raise SystemExit(main())
