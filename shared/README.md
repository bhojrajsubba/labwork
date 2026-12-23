# Shared lab infrastructure

## Logging standard

Every new lab ships with full structured JSON logging for the web app, workers,
and database. The canonical helper lives at `shared/python/lab_logging.py` and is
copied into each lab image when the Docker build context is the repository root.

### Required behavior

- One JSON object per line on stdout/stderr, so logs are visible with
  `docker compose logs` and `make logs`.
- Standard fields: `timestamp`, `level`, `service`, `mode`, `pid`, `logger`,
  `event`, plus event-specific fields.
- HTTP middleware logs every request and response: method, path, headers, raw
  body, form fields, JSON, session, status, duration, response headers, and
  response body (dynamic routes).
- Auth and business events log the raw submitted credentials, reset tokens,
  generated tokens and reset links, password changes, and authorization results.
- SQLAlchemy logs every SQL statement, raw bound parameters, commit/rollback,
  and duration through `attach_sql_logging(engine)`.
- The PostgreSQL container is configured with `log_statement=all`,
  `log_connections=on`, `log_disconnections=on`, and duration logging.
- Caller fields are merged into the top-level JSON object even when they use
  names reserved by Python's `LogRecord` (for example `name` or `module`).
  Static asset responses are logged without forcing body conversion.

### Lab-only notice

These logs contain synthetic passwords, tokens, cookies, and raw SQL parameters
on purpose. Do not reuse this logging policy for real credentials or
production customer data.

### Environment variables

| Variable | Default | Purpose |
|---|---|---|
| `LOG_LEVEL` | `INFO` | Python log level for the JSON lab logger |
| `LOG_SQL` | `1` | Set to `0` to suppress SQLAlchemy query events |
| `LOG_BODY_LIMIT` | `65536` | Maximum dynamic response body bytes written per request |
| `SERVICE_NAME` | per compose service | Service label included in every log line |

### Docker build integration

Because the helper is shared across categories, new lab compose services build
from the repository root context and point at the lab Dockerfile:

```yaml
build:
  context: .
  dockerfile: labs/<category>/<lab>/app/Dockerfile
```

Inside the Dockerfile copy `shared/python/lab_logging.py` next to the app code.
Standalone compose files inside a lab directory use `context: ../../..` and the
same repository-relative dockerfile path.
