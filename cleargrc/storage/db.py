"""SQLite engine and session helpers."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from sqlalchemy import create_engine, event
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from cleargrc.config import db_path, ensure_home
from cleargrc.storage.orm import Base

_ENGINE: Engine | None = None
_SESSION_FACTORY: sessionmaker[Session] | None = None


def _sqlite_url(path: Path) -> str:
    return f"sqlite:///{path}"


def get_engine(path: Path | None = None) -> Engine:
    global _ENGINE, _SESSION_FACTORY
    target = path or db_path()
    if _ENGINE is None or str(target) not in str(_ENGINE.url):
        ensure_home()
        target.parent.mkdir(parents=True, exist_ok=True)
        _ENGINE = create_engine(
            _sqlite_url(target),
            future=True,
            connect_args={"check_same_thread": False},
        )

        @event.listens_for(_ENGINE, "connect")
        def _set_sqlite_pragma(dbapi_connection, _connection_record) -> None:  # type: ignore[no-untyped-def]
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.close()

        _SESSION_FACTORY = sessionmaker(bind=_ENGINE, expire_on_commit=False, future=True)
    return _ENGINE


def reset_engine() -> None:
    global _ENGINE, _SESSION_FACTORY
    if _ENGINE is not None:
        _ENGINE.dispose()
    _ENGINE = None
    _SESSION_FACTORY = None


def init_db(path: Path | None = None) -> Engine:
    engine = get_engine(path)
    Base.metadata.create_all(engine)
    return engine


@contextmanager
def get_session(path: Path | None = None) -> Iterator[Session]:
    init_db(path)
    assert _SESSION_FACTORY is not None
    session = _SESSION_FACTORY()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()
