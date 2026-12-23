"""OrbitDesk background worker.

The worker owns password-reset issuance. Forgot-password requests enqueue a
password_resets row with token_hash = NULL and notify the worker. The worker
wakes, generates the reset token, stores its hash, and commits.

In the lab no email is actually delivered; the generated token and link are
logged and the product UI only says a reset email will be sent.
"""

from __future__ import annotations

import logging_setup  # noqa: F401
import hashlib
import os
import secrets
import signal
import time
from urllib.parse import quote

import psycopg
from sqlalchemy import func, select

import config
from db import PasswordReset, SessionLocal, User, WorkerState, utcnow
from lab_logging import log

STOP = False


def _handle_signal(signum, frame):
    global STOP
    STOP = True
    log("worker.signal_received", level=30, signal=signum)


signal.signal(signal.SIGTERM, _handle_signal)
signal.signal(signal.SIGINT, _handle_signal)


def update_worker_state(status="online", processed_delta=0):
    with SessionLocal() as db:
        state = db.get(WorkerState, 1)
        if state is None:
            state = WorkerState(
                id=1,
                last_seen=utcnow(),
                status=status,
                pid=os.getpid(),
                processed_jobs=processed_delta,
            )
            db.add(state)
        else:
            state.last_seen = utcnow()
            state.status = status
            state.pid = os.getpid()
            state.processed_jobs = (state.processed_jobs or 0) + processed_delta
        db.commit()


def drain_pending_jobs():
    """Claim and process every queued password reset row.

    ``FOR UPDATE SKIP LOCKED`` lets the worker claim queued rows safely. While
    the row is still uncommitted with token_hash = NULL, other database
    sessions can read the last committed row (with NULL) until the worker
    commits the generated hash.
    """
    processed = 0
    while not STOP:
        with SessionLocal() as db:
            job = db.scalars(
                select(PasswordReset)
                .where(
                    PasswordReset.token_hash.is_(None),
                    PasswordReset.used_at.is_(None),
                    PasswordReset.expires_at > func.now(),
                )
                .order_by(PasswordReset.id)
                .with_for_update(skip_locked=True)
                .limit(1)
            ).first()
            if job is None:
                db.rollback()
                break

            started = time.perf_counter()
            user = db.get(User, job.user_id)
            email = user.email if user else None
            log(
                "worker.job_claimed",
                reset_id=job.id,
                user_id=job.user_id,
                email=email,
                token_hash=job.token_hash,
                expires_at=job.expires_at.isoformat() if job.expires_at else None,
            )

            token = secrets.token_urlsafe(32)
            token_hash = hashlib.sha256(token.encode()).hexdigest()
            reset_link = f"/reset-password?email={quote(email or '')}&token={token}"
            log(
                "worker.token_generated",
                reset_id=job.id,
                user_id=job.user_id,
                email=email,
                token=token,
                token_hash=token_hash,
                reset_link=reset_link,
                email_delivered=False,
                note="Email delivery is intentionally not implemented in this lab.",
            )

            job.token_hash = token_hash
            db.commit()
            processed += 1
            log(
                "worker.job_completed",
                reset_id=job.id,
                user_id=job.user_id,
                email=email,
                token_hash=token_hash,
                duration_ms=round((time.perf_counter() - started) * 1000, 3),
                processed_this_drain=processed,
            )
    return processed


def main():
    log(
        "worker.starting",
        pid=os.getpid(),
        database=config.PSQL_DSN,
        wait_seconds=config.WORKER_WAIT_SECONDS,
        heartbeat_seconds=config.WORKER_HEARTBEAT_SECONDS,
    )

    last_heartbeat = 0.0
    while not STOP:
        try:
            with psycopg.connect(config.PSQL_DSN, autocommit=True) as listen_conn:
                listen_conn.execute("LISTEN reset_jobs")
                log("worker.listening", channel="reset_jobs")

                initial = drain_pending_jobs()
                update_worker_state("online", initial)
                last_heartbeat = time.monotonic()

                while not STOP:
                    for notify in listen_conn.notifies(
                        timeout=config.WORKER_WAIT_SECONDS, stop_after=1
                    ):
                        log(
                            "worker.notification_received",
                            channel=notify.channel,
                            payload=notify.payload,
                            notifier_pid=notify.pid,
                        )

                    processed = drain_pending_jobs()
                    now = time.monotonic()
                    if processed or now - last_heartbeat >= config.WORKER_HEARTBEAT_SECONDS:
                        update_worker_state("online", processed)
                        last_heartbeat = now
                    if processed:
                        log("worker.drain_complete", processed=processed)
        except Exception as error:
            log(
                "worker.listener_error",
                level=40,
                error=repr(error),
                exc_info=True,
            )
            try:
                update_worker_state("reconnecting", 0)
            except Exception as state_error:
                log("worker.state_error", level=40, error=repr(state_error))
            time.sleep(1.0)

    try:
        update_worker_state("offline", 0)
    except Exception as error:
        log("worker.shutdown_state_error", level=40, error=repr(error))
    log("worker.stopped", pid=os.getpid())


if __name__ == "__main__":
    main()
