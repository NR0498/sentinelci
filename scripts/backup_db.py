"""Automated PostgreSQL backup and restore verification CLI (RPO <= 5m / RTO <= 30m)."""

from __future__ import annotations

import argparse
import hashlib
import os
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path


def normalize_pg_url(database_url: str) -> str:
    """Convert SQLAlchemy psycopg URL into a libpq-compatible postgresql:// URL."""
    url = database_url.strip()
    if url.startswith("postgresql+psycopg://"):
        return "postgresql://" + url[len("postgresql+psycopg://"):]
    if url.startswith("postgresql+psycopg2://"):
        return "postgresql://" + url[len("postgresql+psycopg2://"):]
    return url


def compute_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def build_pg_dump_command(database_url: str, output_file: Path) -> list[str]:
    return [
        "pg_dump",
        "--format=custom",
        "--no-owner",
        "--no-privileges",
        f"--file={output_file}",
        normalize_pg_url(database_url),
    ]


def build_pg_restore_command(database_url: str, backup_file: Path) -> list[str]:
    return [
        "pg_restore",
        "--clean",
        "--if-exists",
        "--no-owner",
        "--no-privileges",
        f"--dbname={normalize_pg_url(database_url)}",
        str(backup_file),
    ]


def run_backup(
    database_url: str,
    output_dir: Path,
    s3_bucket: str | None = None,
    s3_prefix: str = "backups/postgres/",
) -> tuple[Path, str]:
    if not shutil.which("pg_dump"):
        raise RuntimeError("pg_dump binary not found on PATH.")
    output_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out_file = output_dir / f"sentinelci-{ts}.dump"
    cmd = build_pg_dump_command(database_url, out_file)
    proc = subprocess.run(cmd, check=False, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(f"pg_dump failed: {proc.stderr.strip()}")

    checksum = compute_sha256(out_file)
    (out_file.with_suffix(".dump.sha256")).write_text(
        f"{checksum}  {out_file.name}\n", encoding="utf-8"
    )

    if s3_bucket:
        import boto3

        client = boto3.client("s3")
        key = f"{s3_prefix.rstrip('/')}/{out_file.name}"
        client.upload_file(
            str(out_file),
            s3_bucket,
            key,
            ExtraArgs={"ServerSideEncryption": "aws:kms"},
        )
    return out_file, checksum


def run_restore(database_url: str, backup_file: Path) -> None:
    if not shutil.which("pg_restore"):
        raise RuntimeError("pg_restore binary not found on PATH.")
    if not backup_file.is_file():
        raise FileNotFoundError(f"Backup archive not found: {backup_file}")
    cmd = build_pg_restore_command(database_url, backup_file)
    proc = subprocess.run(cmd, check=False, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(f"pg_restore failed: {proc.stderr.strip()}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="scripts/backup_db.py",
        description="PostgreSQL backup and restore drill helper for SentinelCI.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    b_p = sub.add_parser("backup", help="Create a custom-format PostgreSQL dump + SHA-256.")
    b_p.add_argument("--database-url", default=os.getenv("DATABASE_URL", ""))
    b_p.add_argument("--output-dir", default="backups")
    b_p.add_argument("--s3-bucket", default="")

    r_p = sub.add_parser("restore", help="Restore a PostgreSQL dump into a target database.")
    r_p.add_argument("--database-url", default=os.getenv("DATABASE_URL", ""))
    r_p.add_argument("--backup-file", required=True)
    return parser


def main(argv: list[str] | None = None) -> int:  # pragma: no cover
    args = build_parser().parse_args(argv)
    if not args.database_url:
        raise SystemExit("DATABASE_URL or --database-url is required.")
    if args.command == "backup":
        path, digest = run_backup(
            args.database_url,
            Path(args.output_dir),
            s3_bucket=args.s3_bucket or None,
        )
        print(f"Backup written: {path} (sha256={digest})")
    elif args.command == "restore":
        run_restore(args.database_url, Path(args.backup_file))
        print(f"Restore completed from {args.backup_file}")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
