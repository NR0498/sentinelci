"""orchestrator job metadata, approval status, and scoped cache table

Revision ID: 0002_orchestrator_extensions
Revises: 0001_initial_schema
Create Date: 2026-12-24 10:45:00+00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0002_orchestrator_extensions"
down_revision: str | None = "0001_initial_schema"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("pipeline_runs") as batch_op:
        batch_op.drop_constraint("ck_pipeline_runs_valid_run_status", type_="check")
        batch_op.create_check_constraint(
            "ck_pipeline_runs_valid_run_status",
            "status IN ('queued', 'running', 'awaiting_approval', "
            "'passed', 'failed', 'cancelled', 'timed_out')",
        )

    with op.batch_alter_table("pipeline_jobs") as batch_op:
        batch_op.add_column(
            sa.Column(
                "image",
                sa.Text(),
                nullable=False,
                server_default="python:3.11-slim",
            )
        )
        batch_op.add_column(sa.Column("environment_name", sa.Text(), nullable=True))
        batch_op.add_column(
            sa.Column("max_retries", sa.Integer(), nullable=False, server_default="0")
        )
        batch_op.add_column(
            sa.Column(
                "timeout_minutes", sa.Integer(), nullable=False, server_default="15"
            )
        )

    with op.batch_alter_table("pipeline_steps") as batch_op:
        batch_op.add_column(
            sa.Column("command", sa.Text(), nullable=False, server_default="")
        )
        batch_op.add_column(
            sa.Column(
                "timeout_seconds", sa.Integer(), nullable=False, server_default="600"
            )
        )

    op.create_table(
        "cache_entries",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "organization_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "project_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("projects.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("trust_scope", sa.Text(), nullable=False),
        sa.Column("cache_key", sa.Text(), nullable=False),
        sa.Column("object_key", sa.Text(), nullable=False, unique=True),
        sa.Column("size_bytes", sa.BigInteger(), nullable=False),
        sa.Column("sha256", sa.Text(), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_accessed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint(
            "project_id",
            "trust_scope",
            "cache_key",
            name="uq_cache_project_scope_key",
        ),
        sa.CheckConstraint(
            "trust_scope IN ('trusted', 'fork')",
            name="ck_cache_entries_valid_cache_trust_scope",
        ),
        sa.CheckConstraint(
            "size_bytes >= 0",
            name="ck_cache_entries_cache_size_non_negative",
        ),
    )
    op.create_index(
        "ix_cache_entries_organization_id", "cache_entries", ["organization_id"]
    )
    op.create_index("ix_cache_entries_project_id", "cache_entries", ["project_id"])
    op.create_index(
        "ix_cache_entries_project_scope_expires",
        "cache_entries",
        ["project_id", "trust_scope", "expires_at"],
    )


def downgrade() -> None:
    op.drop_table("cache_entries")

    with op.batch_alter_table("pipeline_steps") as batch_op:
        batch_op.drop_column("timeout_seconds")
        batch_op.drop_column("command")

    with op.batch_alter_table("pipeline_jobs") as batch_op:
        batch_op.drop_column("timeout_minutes")
        batch_op.drop_column("max_retries")
        batch_op.drop_column("environment_name")
        batch_op.drop_column("image")

    with op.batch_alter_table("pipeline_runs") as batch_op:
        batch_op.drop_constraint("ck_pipeline_runs_valid_run_status", type_="check")
        batch_op.create_check_constraint(
            "ck_pipeline_runs_valid_run_status",
            "status IN ('queued', 'running', 'passed', 'failed', 'cancelled', 'timed_out')",
        )
