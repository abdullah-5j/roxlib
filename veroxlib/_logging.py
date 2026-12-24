"""Opt-in logging with a context-local run id. Importing verox configures nothing."""

from __future__ import annotations

import contextvars
import logging
import os
import uuid

_run_id: contextvars.ContextVar[str] = contextvars.ContextVar("verox_run_id", default="")

LOGGER_NAME = "verox"


def get_logger(name: str = LOGGER_NAME) -> logging.Logger:
    return logging.getLogger(name)


def new_run_id(prefix: str = "") -> str:
    rid = (f"{prefix}-" if prefix else "") + uuid.uuid4().hex[:16]
    _run_id.set(rid)
    return rid


def set_run_id(run_id: str) -> None:
    _run_id.set(run_id or "")


def get_run_id() -> str:
    return _run_id.get()


class RunIdFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        if not getattr(record, "run_id", ""):
            record.run_id = get_run_id() or "-"
        return True


def setup_logger(name: str = LOGGER_NAME, level: int = logging.INFO) -> logging.Logger:
    """Attach a human-readable StreamHandler for CLI/application use. Idempotent."""
    logger = logging.getLogger(name)
    if not any(isinstance(h, logging.StreamHandler) for h in logger.handlers):
        handler = logging.StreamHandler()
        handler.setFormatter(
            logging.Formatter("[%(asctime)s] [%(levelname)s] [run=%(run_id)s] %(message)s", "%Y-%m-%d %H:%M:%S")
        )
        handler.addFilter(RunIdFilter())
        logger.addHandler(handler)
        env_level = os.environ.get("VEROX_LOG_LEVEL", "")
        logger.setLevel(int(env_level) if env_level.isdigit() else level)
    return logger


__all__ = ["get_logger", "new_run_id", "set_run_id", "get_run_id", "RunIdFilter", "setup_logger"]
