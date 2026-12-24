"""Perkwise background coupon-redemption worker.

The app accepts a promo code, inserts a ``pending`` coupon_redemptions row and
sends ``NOTIFY coupon_jobs``. This worker claims pending jobs and processes up
to ``PROMO_WORKER_CONCURRENCY`` redemptions at the same time.

Vulnerable mode (MODE=vulnerable):
  Each job performs an unlocked eligibility read (used_count < max_uses), waits
  through the simulated promo-review call, and then unconditionally increments
  the coupon counter, credits the wallet, and confirms the redemption. Several
  jobs that all read the same stale counter can therefore confirm.

Secure mode (MODE=secure):
  After the same review delay, the job claims one use of the coupon with a
  single conditional UPDATE. PostgreSQL serializes concurrent updates on the
  coupon row and re-evaluates the predicate, so only one job can win. Losers
  are rejected and credit nothing.
"""

from __future__ import annotations

import logging_setup  # noqa: F401
import os
import signal
import time
from concurrent.futures import ThreadPoolExecutor

import psycopg
from sqlalchemy import select, text, update

import config
from db import Coupon, CouponRedemption, SessionLocal, User, WorkerState, utcnow
from lab_logging import log

MODE = os.environ.get("MODE", "vulnerable").strip().lower()
if MODE not in {"vulnerable", "secure"}:
    MODE = "vulnerable"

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


def reset_stale_processing():
    """Return jobs left in 'processing' by a previous worker crash to pending."""
    with SessionLocal() as db:
        result = db.execute(
            update(CouponRedemption)
            .where(CouponRedemption.status == "processing")
            .values(status="pending", processing_at=None)
        )
        db.commit()
        if result.rowcount:
            log(
                "worker.stale_jobs_requeued",
                count=result.rowcount,
            )


def claim_pending(limit):
    """Atomically claim up to ``limit`` pending redemption jobs."""
    if limit <= 0:
        return []
    now = utcnow()
    with SessionLocal() as db:
        rows = db.execute(
            text(
                """
                WITH picked AS (
                    SELECT id
                    FROM coupon_redemptions
                    WHERE status = 'pending'
                    ORDER BY id
                    FOR UPDATE SKIP LOCKED
                    LIMIT :claim_limit
                )
                UPDATE coupon_redemptions AS r
                SET status = 'processing', processing_at = :now
                FROM picked
                WHERE r.id = picked.id
                RETURNING r.id, r.coupon_id, r.user_id, r.amount_cents, r.request_id
                """
            ),
            {"claim_limit": limit, "now": now},
        ).mappings().all()
        db.commit()

    claimed = sorted((dict(row) for row in rows), key=lambda row: row["id"])
    if claimed:
        log(
            "worker.jobs_claimed",
            count=len(claimed),
            redemption_ids=[row["id"] for row in claimed],
            requested_limit=limit,
            status="processing",
        )
    return claimed


def reject_job(redemption_id, reason, details=None):
    """Mark a claimed job rejected and record the reason."""
    details = details or {}
    with SessionLocal() as db:
        job = db.get(CouponRedemption, redemption_id)
        if job is None:
            log("worker.reject_missing_job", redemption_id=redemption_id, reason=reason)
            return
        job.status = "rejected"
        job.reason = reason
        job.processed_at = utcnow()
        db.commit()
        log(
            "worker.redemption_rejected",
            redemption_id=job.id,
            coupon_id=job.coupon_id,
            user_id=job.user_id,
            request_id=job.request_id,
            reason=reason,
            amount_cents=job.amount_cents,
            **details,
        )


def finalize_vulnerable(redemption_id, check):
    """Vulnerable confirmation: unconditional increment and credit."""
    with SessionLocal() as db:
        job = db.get(CouponRedemption, redemption_id)
        if job is None:
            log("worker.finalize_missing_job", redemption_id=redemption_id)
            return
        if job.status != "processing":
            log(
                "worker.finalize_unexpected_status",
                level=30,
                redemption_id=redemption_id,
                status=job.status,
            )
            return

        new_used_count = db.scalar(
            update(Coupon)
            .where(Coupon.id == job.coupon_id)
            .values(used_count=Coupon.used_count + 1)
            .returning(Coupon.used_count)
        )
        new_wallet_cents = db.scalar(
            update(User)
            .where(User.id == job.user_id)
            .values(wallet_cents=User.wallet_cents + job.amount_cents)
            .returning(User.wallet_cents)
        )
        job.status = "confirmed"
        job.reason = None
        job.processed_at = utcnow()
        db.commit()

        log(
            "worker.coupon_counter_incremented",
            redemption_id=job.id,
            coupon_id=job.coupon_id,
            code=check.get("code"),
            used_count=new_used_count,
            max_uses=check.get("max_uses"),
            eligibility_snapshot_used_count=check.get("used_count"),
            invariant_enforced=False,
        )
        log(
            "worker.redemption_confirmed",
            redemption_id=job.id,
            coupon_id=job.coupon_id,
            user_id=job.user_id,
            email=check.get("email"),
            code=check.get("code"),
            amount_cents=job.amount_cents,
            used_count=new_used_count,
            max_uses=check.get("max_uses"),
            wallet_cents=new_wallet_cents,
            request_id=job.request_id,
            mode=MODE,
        )
        log(
            "worker.wallet_credited",
            redemption_id=job.id,
            user_id=job.user_id,
            email=check.get("email"),
            amount_cents=job.amount_cents,
            wallet_cents=new_wallet_cents,
            mode=MODE,
        )


def finalize_secure(redemption_id, check):
    """Secure confirmation: atomically claim one coupon use after the delay."""
    with SessionLocal() as db:
        job = db.get(CouponRedemption, redemption_id)
        if job is None:
            log("worker.finalize_missing_job", redemption_id=redemption_id)
            return
        if job.status != "processing":
            log(
                "worker.finalize_unexpected_status",
                level=30,
                redemption_id=redemption_id,
                status=job.status,
            )
            return

        claim_row = db.execute(
            update(Coupon)
            .where(
                Coupon.id == job.coupon_id,
                Coupon.active.is_(True),
                Coupon.used_count < Coupon.max_uses,
            )
            .values(used_count=Coupon.used_count + 1)
            .returning(Coupon.used_count, Coupon.max_uses)
        ).first()

        if claim_row is None:
            coupon = db.get(Coupon, job.coupon_id)
            job.status = "rejected"
            job.reason = "coupon_already_redeemed"
            job.processed_at = utcnow()
            db.commit()
            log(
                "worker.coupon_atomic_claim",
                redemption_id=job.id,
                coupon_id=job.coupon_id,
                claimed=False,
                used_count=coupon.used_count if coupon else None,
                max_uses=coupon.max_uses if coupon else None,
                eligibility_snapshot_used_count=check.get("used_count"),
            )
            log(
                "worker.redemption_rejected",
                redemption_id=job.id,
                coupon_id=job.coupon_id,
                user_id=job.user_id,
                email=check.get("email"),
                request_id=job.request_id,
                reason="coupon_already_redeemed",
                amount_cents=job.amount_cents,
                used_count=coupon.used_count if coupon else None,
                max_uses=coupon.max_uses if coupon else None,
            )
            return

        new_used_count, max_uses = claim_row
        log(
            "worker.coupon_atomic_claim",
            redemption_id=job.id,
            coupon_id=job.coupon_id,
            claimed=True,
            used_count=new_used_count,
            max_uses=max_uses,
            eligibility_snapshot_used_count=check.get("used_count"),
        )

        new_wallet_cents = db.scalar(
            update(User)
            .where(User.id == job.user_id)
            .values(wallet_cents=User.wallet_cents + job.amount_cents)
            .returning(User.wallet_cents)
        )
        job.status = "confirmed"
        job.reason = None
        job.processed_at = utcnow()
        db.commit()

        log(
            "worker.redemption_confirmed",
            redemption_id=job.id,
            coupon_id=job.coupon_id,
            user_id=job.user_id,
            email=check.get("email"),
            code=check.get("code"),
            amount_cents=job.amount_cents,
            used_count=new_used_count,
            max_uses=max_uses,
            wallet_cents=new_wallet_cents,
            request_id=job.request_id,
            mode=MODE,
        )
        log(
            "worker.wallet_credited",
            redemption_id=job.id,
            user_id=job.user_id,
            email=check.get("email"),
            amount_cents=job.amount_cents,
            wallet_cents=new_wallet_cents,
            mode=MODE,
        )


def process_redemption(claim):
    """Process one claimed redemption job from eligibility through finalize."""
    redemption_id = claim["id"]
    started = time.perf_counter()
    log(
        "worker.redemption_processing",
        redemption_id=redemption_id,
        coupon_id=claim["coupon_id"],
        user_id=claim["user_id"],
        amount_cents=claim["amount_cents"],
        request_id=claim.get("request_id"),
        mode=MODE,
    )

    try:
        # Phase 1: unlocked eligibility read in its own short transaction.
        with SessionLocal() as db:
            job = db.get(CouponRedemption, redemption_id)
            if job is None:
                log(
                    "worker.job_disappeared",
                    level=30,
                    redemption_id=redemption_id,
                )
                return
            coupon = db.get(Coupon, job.coupon_id)
            user = db.get(User, job.user_id)
            if coupon is None or user is None:
                reason = "coupon_missing" if coupon is None else "user_missing"
                check = {
                    "code": coupon.code if coupon else None,
                    "used_count": coupon.used_count if coupon else None,
                    "max_uses": coupon.max_uses if coupon else None,
                    "active": coupon.active if coupon else None,
                    "email": user.email if user else None,
                    "wallet_cents": user.wallet_cents if user else None,
                }
                log(
                    "worker.eligibility_checked",
                    redemption_id=redemption_id,
                    request_id=job.request_id,
                    user_id=job.user_id,
                    coupon_id=job.coupon_id,
                    eligible=False,
                    reason=reason,
                    **check,
                )
                job.status = "rejected"
                job.reason = reason
                job.processed_at = utcnow()
                db.commit()
                log(
                    "worker.redemption_rejected",
                    redemption_id=redemption_id,
                    coupon_id=job.coupon_id,
                    user_id=job.user_id,
                    email=check.get("email"),
                    request_id=job.request_id,
                    reason=reason,
                    amount_cents=job.amount_cents,
                )
                return

            eligible = bool(coupon.active and (coupon.used_count or 0) < coupon.max_uses)
            reason = None
            if not coupon.active:
                reason = "coupon_inactive"
            elif not eligible:
                reason = "coupon_already_redeemed"

            check = {
                "code": coupon.code,
                "used_count": coupon.used_count,
                "max_uses": coupon.max_uses,
                "active": coupon.active,
                "email": user.email,
                "wallet_cents": user.wallet_cents,
            }

            log(
                "worker.eligibility_checked",
                redemption_id=redemption_id,
                coupon_id=coupon.id,
                user_id=user.id,
                email=user.email,
                request_id=job.request_id,
                code=coupon.code,
                used_count=coupon.used_count,
                max_uses=coupon.max_uses,
                active=coupon.active,
                wallet_cents=user.wallet_cents,
                eligible=eligible,
                reason=reason,
                mode=MODE,
            )

            if not eligible:
                job.status = "rejected"
                job.reason = reason
                job.processed_at = utcnow()
                db.commit()
                log(
                    "worker.redemption_rejected",
                    redemption_id=redemption_id,
                    coupon_id=job.coupon_id,
                    user_id=job.user_id,
                    email=user.email,
                    request_id=job.request_id,
                    reason=reason,
                    amount_cents=job.amount_cents,
                    used_count=coupon.used_count,
                    max_uses=coupon.max_uses,
                )
                return

        # Phase 2: slow asynchronous promo-review call. No DB lock is held
        # here; other jobs can read the same coupon snapshot while we wait.
        delay_ms = config.PROMO_REVIEW_DELAY_MS
        log(
            "worker.promo_review_started",
            redemption_id=redemption_id,
            request_id=claim.get("request_id"),
            code=check.get("code"),
            delay_ms=delay_ms,
            mode=MODE,
        )
        time.sleep(max(0, delay_ms) / 1000.0)
        log(
            "worker.promo_review_finished",
            redemption_id=redemption_id,
            request_id=claim.get("request_id"),
            code=check.get("code"),
            delay_ms=delay_ms,
            mode=MODE,
        )

        # Phase 3: finalize. This is where vulnerable and secure diverge.
        if MODE == "secure":
            finalize_secure(redemption_id, check)
        else:
            finalize_vulnerable(redemption_id, check)

        log(
            "worker.redemption_finished",
            redemption_id=redemption_id,
            request_id=claim.get("request_id"),
            duration_ms=round((time.perf_counter() - started) * 1000, 3),
            mode=MODE,
        )
    except Exception as error:
        log(
            "worker.redemption_error",
            level=40,
            redemption_id=redemption_id,
            request_id=claim.get("request_id"),
            error=repr(error),
            exc_info=True,
        )
        try:
            reject_job(redemption_id, "worker_error", {"error": repr(error)})
        except Exception as reject_error:
            log(
                "worker.rejection_error",
                level=40,
                redemption_id=redemption_id,
                error=repr(reject_error),
                exc_info=True,
            )


def main():
    log(
        "worker.starting",
        pid=os.getpid(),
        mode=MODE,
        database=config.PSQL_DSN,
        concurrency=config.PROMO_WORKER_CONCURRENCY,
        review_delay_ms=config.PROMO_REVIEW_DELAY_MS,
        poll_seconds=config.PROMO_WORKER_POLL_SECONDS,
        heartbeat_seconds=config.WORKER_HEARTBEAT_SECONDS,
    )

    reset_stale_processing()
    executor = ThreadPoolExecutor(
        max_workers=config.PROMO_WORKER_CONCURRENCY,
        thread_name_prefix="promo",
    )
    futures = {}

    try:
        while not STOP:
            try:
                with psycopg.connect(config.PSQL_DSN, autocommit=True) as listen_conn:
                    listen_conn.execute("LISTEN coupon_jobs")
                    log("worker.listening", channel="coupon_jobs", pid=os.getpid())
                    last_heartbeat = 0.0

                    while not STOP:
                        completed = 0
                        for future in list(futures):
                            if not future.done():
                                continue
                            redemption_id = futures.pop(future)
                            completed += 1
                            try:
                                future.result()
                            except Exception as error:
                                log(
                                    "worker.future_error",
                                    level=40,
                                    redemption_id=redemption_id,
                                    error=repr(error),
                                    exc_info=True,
                                )

                        free_slots = config.PROMO_WORKER_CONCURRENCY - len(futures)
                        if free_slots > 0 and not STOP:
                            for claim in claim_pending(free_slots):
                                future = executor.submit(process_redemption, claim)
                                futures[future] = claim["id"]

                        now = time.monotonic()
                        if completed or now - last_heartbeat >= config.WORKER_HEARTBEAT_SECONDS:
                            update_worker_state("online", completed)
                            last_heartbeat = now

                        for notify in listen_conn.notifies(
                            timeout=config.PROMO_WORKER_POLL_SECONDS,
                            stop_after=1,
                        ):
                            log(
                                "worker.notification_received",
                                channel=notify.channel,
                                payload=notify.payload,
                                notifier_pid=notify.pid,
                            )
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
    finally:
        if futures:
            log("worker.waiting_for_active_jobs", active=len(futures))
        try:
            executor.shutdown(wait=True)
        except Exception as error:
            log("worker.executor_shutdown_error", level=40, error=repr(error))
        try:
            update_worker_state("offline", 0)
        except Exception as error:
            log("worker.shutdown_state_error", level=40, error=repr(error))
        log("worker.stopped", pid=os.getpid())


if __name__ == "__main__":
    main()
