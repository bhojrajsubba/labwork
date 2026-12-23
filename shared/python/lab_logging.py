"""Shared structured logging for all labwork applications and workers.

Lab-only policy
---------------
These labs intentionally run on synthetic data and the requested logging
standard is *full visibility*: request bodies, passwords, reset tokens, session
cookies, raw SQL statements and bound SQL parameters are written to the JSON
log stream without redaction. Never copy this verbatim into a production
system handling real credentials.

Every lab should call ``configure_logging(service, mode)`` before creating
database engines and ``attach_sql_logging(engine)`` on each SQLAlchemy engine.
Flask apps additionally call ``init_request_logging(app, product, mode)``.
"""

from __future__ import annotations

import json
import logging
import os
import sys
import time
import uuid
from datetime import datetime, timezone

from flask import g, request, session
from werkzeug.exceptions import HTTPException

_STANDARD_ATTRS = set(
    logging.LogRecord("", 0, "", 0, "", (), None).__dict__.keys()
)
_STANDARD_ATTRS.update({"message", "asctime", "taskName"})

BODY_LIMIT = int(os.environ.get("LOG_BODY_LIMIT", "65536"))


def _json_safe(value):
    if isinstance(value, dict):
        return {str(key): _json_safe(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_json_safe(item) for item in value]
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", errors="replace")
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return repr(value)


class JsonFormatter(logging.Formatter):
    def __init__(self, service, mode):
        super().__init__()
        self.service = service
        self.mode = mode

    def format(self, record):
        created = datetime.fromtimestamp(record.created, tz=timezone.utc)
        payload = {
            "timestamp": created.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            "level": record.levelname,
            "service": self.service,
            "mode": self.mode,
            "pid": record.process,
            "logger": record.name,
            "event": record.getMessage(),
        }
        for key, value in record.__dict__.items():
            if key in _STANDARD_ATTRS or key.startswith("_"):
                continue
            payload[key] = _json_safe(value)
        for key, value in getattr(record, "_lab_fields", {}).items():
            if key in payload:
                payload[f"field_{key}"] = _json_safe(value)
            else:
                payload[key] = _json_safe(value)
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        if record.stack_info:
            payload["stack"] = self.formatStack(record.stack_info)
        return json.dumps(payload, ensure_ascii=False, default=str)


def configure_logging(service=None, mode=None):
    """Configure the root logging stream to emit one JSON object per line."""
    service = service or os.environ.get("SERVICE_NAME", "labwork")
    mode = (mode or os.environ.get("MODE", "vulnerable")).strip().lower()
    level_name = os.environ.get("LOG_LEVEL", "INFO").strip().upper()
    level = getattr(logging, level_name, logging.INFO)

    logger = logging.getLogger("lab")
    logger.setLevel(level)
    logger.propagate = False
    logger.handlers.clear()
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter(service, mode))
    logger.addHandler(handler)

    # Keep third-party request logging quiet so the JSON stream stays canonical.
    for noisy in ("werkzeug", "gunicorn.access"):
        logging.getLogger(noisy).setLevel(logging.WARNING)

    log(
        "service.logging_configured",
        service=service,
        lab_mode=mode,
        log_level=logging.getLevelName(level),
        raw_secrets_logged=True,
        body_limit=BODY_LIMIT,
    )
    return logger


def log(event, level=logging.INFO, **fields):
    # Keep caller fields in a private ``extra`` key: ``LogRecord`` already
    # reserves common names such as ``name``, ``module``, ``args`` and
    # ``message``. The formatter merges them into the top-level JSON object.
    logging.getLogger("lab").log(
        level, event, extra={"_lab_fields": fields} if fields else None
    )


def _sql_enabled():
    return os.environ.get("LOG_SQL", "1").strip().lower() not in {"0", "false", "no", "off"}


def attach_sql_logging(engine):
    """Log every SQLAlchemy query with statement, raw bind params and timing."""
    from sqlalchemy import event

    event.listen(
        engine,
        "connect",
        lambda dbapi_connection, connection_record: log(
            "db.connect",
            dsn=engine.url.render_as_string(hide_password=False),
            connection_id=id(connection_record),
        ),
    )
    event.listen(
        engine,
        "close",
        lambda dbapi_connection, connection_record: log(
            "db.disconnect",
            connection_id=id(connection_record),
        ),
    )
    event.listen(engine, "commit", lambda conn: log("db.commit"))
    event.listen(engine, "rollback", lambda conn: log("db.rollback"))
    event.listen(engine, "savepoint", lambda conn, name: log("db.savepoint", name=name))

    def before_cursor_execute(conn, cursor, statement, parameters, context, executemany):
        conn.info.setdefault("_lab_query_stack", []).append(time.perf_counter())

    def after_cursor_execute(conn, cursor, statement, parameters, context, executemany):
        stack = conn.info.setdefault("_lab_query_stack", [])
        started = stack.pop() if stack else time.perf_counter()
        duration_ms = round((time.perf_counter() - started) * 1000, 3)
        if _sql_enabled():
            log(
                "db.query",
                sql=statement,
                parameters=parameters,
                duration_ms=duration_ms,
                rowcount=getattr(cursor, "rowcount", None),
                executemany=executemany,
            )

    event.listen(engine, "before_cursor_execute", before_cursor_execute)
    event.listen(engine, "after_cursor_execute", after_cursor_execute)


def init_request_logging(app, product, mode_label):
    """Log every HTTP request/response, including raw bodies and session data."""

    @app.before_request
    def _before_request():
        g._lab_request_started = time.perf_counter()
        g._lab_request_id = request.headers.get("X-Request-ID") or uuid.uuid4().hex
        raw_body = request.get_data(cache=True)
        body_text = raw_body.decode("utf-8", errors="replace") if raw_body else ""
        form_data = request.form.to_dict(flat=False) if request.form else {}
        json_data = request.get_json(silent=True, cache=True) if request.is_json else None
        log(
            "http.request",
            request_id=g._lab_request_id,
            method=request.method,
            path=request.path,
            full_path=request.full_path,
            remote_addr=request.remote_addr,
            headers=dict(request.headers),
            body=body_text,
            form=form_data,
            json=json_data,
            files=list(request.files.keys()),
            session=dict(session),
        )

    @app.after_request
    def _after_request(response):
        started = getattr(g, "_lab_request_started", time.perf_counter())
        duration_ms = round((time.perf_counter() - started) * 1000, 3)
        request_id = getattr(g, "_lab_request_id", uuid.uuid4().hex)
        response.headers.setdefault("X-Request-ID", request_id)
        response.headers.setdefault("X-Lab-Mode", mode_label)
        response.headers.setdefault("X-Product", product)

        log_body = not request.path.startswith("/static/")
        body_text = ""
        response_body_bytes = 0
        if log_body:
            raw_response = response.get_data()
            body_text = raw_response[:BODY_LIMIT].decode("utf-8", errors="replace")
            response_body_bytes = len(raw_response)
        else:
            response_body_bytes = response.content_length or 0
        log(
            "http.response",
            request_id=request_id,
            method=request.method,
            path=request.path,
            status=response.status_code,
            duration_ms=duration_ms,
            response_headers=dict(response.headers),
            response_body=body_text,
            response_body_bytes=response_body_bytes,
            response_body_truncated=log_body and response_body_bytes > BODY_LIMIT,
            session=dict(session),
        )
        return response

    @app.errorhandler(Exception)
    def _handle_exception(error):
        if isinstance(error, HTTPException):
            # Flask wraps unhandled exceptions in a 500 InternalServerError,
            # which is also an HTTPException. Log the original exception.
            if error.code is not None and error.code >= 500:
                original = getattr(error, "original_exception", None) or error
                log(
                    "http.unhandled_exception",
                    level=logging.ERROR,
                    path=request.path,
                    method=request.method,
                    error=repr(original),
                    exc_info=original,
                )
            return error.get_response()
        log(
            "http.unhandled_exception",
            level=logging.ERROR,
            path=request.path,
            method=request.method,
            error=repr(error),
            exc_info=True,
        )
        return (
            json.dumps({"ok": False, "error": "Internal server error"}),
            500,
            {"Content-Type": "application/json"},
        )
