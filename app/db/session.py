import os
from collections.abc import Generator
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from sqlalchemy import Engine, create_engine, event, text
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.db.base import Base


_engine: Engine | None = None
_session_factory: sessionmaker[Session] | None = None
_UNSUPPORTED_LIBPQ_PARAMS = {"supa", "pgbouncer"}


def _raw_configured_database_url() -> str:
    for env_name in (
        "DATABASE_URL",
        "POSTGRES_URL",
        "POSTGRES_URL_NON_POOLING",
        "SUPABASE_DB_URL",
    ):
        val = os.getenv(env_name, "").strip()
        if val:
            return val
    return ""


def _normalize_postgres_url(url: str) -> str:
    if url.startswith("postgres://"):
        url = "postgresql+psycopg://" + url[len("postgres://"):]
    elif url.startswith("postgresql://"):
        url = "postgresql+psycopg://" + url[len("postgresql://"):]

    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    is_supabase = "supabase.co" in host or "supabase.com" in host
    query_pairs = [
        (k, v)
        for k, v in parse_qsl(parts.query, keep_blank_values=True)
        if k.lower() not in _UNSUPPORTED_LIBPQ_PARAMS
    ]
    if is_supabase and not any(k.lower() == "sslmode" for k, _ in query_pairs):
        query_pairs.append(("sslmode", "require"))

    return urlunsplit(
        (
            parts.scheme,
            parts.netloc,
            parts.path,
            urlencode(query_pairs),
            parts.fragment,
        )
    )


def detect_database_provider() -> str:
    url = _raw_configured_database_url().lower()
    if "supabase.co" in url or "supabase.com" in url or os.getenv("SUPABASE_DB_URL"):
        return "supabase"
    if url.startswith(("postgres://", "postgresql://", "postgresql+psycopg://")):
        return "postgresql"
    return "sqlite"


def resolve_database_url() -> str:
    env = os.getenv("APP_ENV", os.getenv("SENTINELCI_ENV", "local")).strip().lower()
    url = _raw_configured_database_url()
    if url:
        if url.startswith(("postgres://", "postgresql://", "postgresql+psycopg://")):
            return _normalize_postgres_url(url)
        return url
    if env != "local":
        raise RuntimeError(
            "DATABASE_URL (or Supabase POSTGRES_URL) must be configured "
            "when APP_ENV is not 'local'."
        )
    if os.getenv("VERCEL") == "1":
        return "sqlite:////tmp/sentinelci-local.db"
    return "sqlite:///./sentinelci-local.db"


def _build_engine(database_url: str) -> Engine:
    kwargs: dict[str, Any] = {"future": True}
    if database_url.startswith("sqlite"):
        kwargs["connect_args"] = {"check_same_thread": False}
        if database_url.endswith(":memory:") or "mode=memory" in database_url:
            kwargs["poolclass"] = StaticPool
    else:
        parts = urlsplit(database_url)
        host = (parts.hostname or "").lower()
        is_pooler = "pooler.supabase.com" in host or parts.port == 6543
        if is_pooler:
            # Disable server-side prepared statements for Supabase PgBouncer Transaction Mode.
            kwargs["connect_args"] = {"prepare_threshold": None}
        kwargs["pool_pre_ping"] = True
        default_pool = "5" if os.getenv("VERCEL") == "1" else "10"
        default_overflow = "10" if os.getenv("VERCEL") == "1" else "20"
        kwargs["pool_size"] = int(os.getenv("DB_POOL_SIZE", default_pool))
        kwargs["max_overflow"] = int(os.getenv("DB_MAX_OVERFLOW", default_overflow))
        kwargs["pool_recycle"] = int(os.getenv("DB_POOL_RECYCLE", "1800"))

    engine = create_engine(database_url, **kwargs)

    if database_url.startswith("sqlite"):
        @event.listens_for(engine, "connect")
        def _set_sqlite_pragma(dbapi_connection, _connection_record):
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()

    return engine


def get_engine() -> Engine:
    global _engine, _session_factory
    if _engine is None:
        _engine = _build_engine(resolve_database_url())
        _session_factory = sessionmaker(
            bind=_engine,
            autoflush=False,
            autocommit=False,
            expire_on_commit=False,
        )
    return _engine


def SessionLocal() -> Session:
    if _session_factory is None:
        get_engine()
    assert _session_factory is not None
    return _session_factory()


def reset_db_engine(database_url: str | None = None) -> Engine:
    global _engine, _session_factory
    if _engine is not None:
        _engine.dispose()
    url = database_url or resolve_database_url()
    _engine = _build_engine(url)
    _session_factory = sessionmaker(
        bind=_engine,
        autoflush=False,
        autocommit=False,
        expire_on_commit=False,
    )
    return _engine


def init_db() -> None:
    import app.db.models  # noqa: F401 - register ORM models on Base.metadata

    Base.metadata.create_all(bind=get_engine())


def get_db() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def check_db_health() -> tuple[bool, str | None]:
    try:
        with get_engine().connect() as conn:
            conn.execute(text("SELECT 1"))
        return True, None
    except Exception as exc:  # pragma: no cover - defensive runtime check
        return False, type(exc).__name__
