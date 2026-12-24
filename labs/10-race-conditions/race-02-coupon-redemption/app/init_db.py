"""Create the schema and seed Perkwise's synthetic rewards data."""

from __future__ import annotations

import logging_setup  # noqa: F401
import time

from sqlalchemy import func, select, text
from werkzeug.security import generate_password_hash

import config
from db import Base, Coupon, SessionLocal, User, WorkerState, engine, utcnow
from lab_logging import log


def wait_for_database(attempts=45, delay=1.0):
    for attempt in range(1, attempts + 1):
        try:
            with engine.connect() as connection:
                connection.execute(text("SELECT 1"))
            log("db.ready", attempt=attempt)
            return
        except Exception as error:
            log("db.waiting", level=20, attempt=attempt, error=repr(error))
            time.sleep(delay)
    raise SystemExit("Database did not become ready in time.")


def seed():
    Base.metadata.create_all(engine)
    log("db.schema_created")

    now = utcnow()
    with SessionLocal() as db:
        user_count = db.scalar(select(func.count(User.id))) or 0
        if user_count == 0:
            for member in config.TEAM:
                user = User(
                    email=member["email"],
                    name=member["name"],
                    title=member["title"],
                    role=member["role"],
                    password_hash=generate_password_hash(member["password"]),
                    avatar_color=member["avatar_color"],
                    wallet_cents=0,
                )
                db.add(user)
                db.flush()
                log(
                    "db.seed_user",
                    user_id=user.id,
                    email=user.email,
                    password=member["password"],
                    role=user.role,
                    title=user.title,
                    wallet_cents=user.wallet_cents,
                )
        else:
            log("db.seed_users_skipped", existing_users=user_count)

        coupon = db.scalar(select(Coupon).where(Coupon.code == config.COUPON_CODE))
        if coupon is None:
            coupon = Coupon(
                code=config.COUPON_CODE,
                title=config.COUPON_TITLE,
                description=config.COUPON_DESCRIPTION,
                value_cents=config.COUPON_VALUE_CENTS,
                max_uses=config.COUPON_MAX_USES,
                used_count=0,
                active=True,
            )
            db.add(coupon)
            db.flush()
            log(
                "db.seed_coupon",
                coupon_id=coupon.id,
                code=coupon.code,
                value_cents=coupon.value_cents,
                max_uses=coupon.max_uses,
                used_count=coupon.used_count,
                active=coupon.active,
            )
        else:
            log("db.seed_coupon_skipped", coupon_id=coupon.id, code=coupon.code)

        state = db.get(WorkerState, 1)
        if state is None:
            state = WorkerState(
                id=1, last_seen=now, status="offline", pid=0, processed_jobs=0
            )
            db.add(state)
            log("db.seed_worker_state")

        db.commit()
        log(
            "db.seed_complete",
            membership_name=config.MEMBERSHIP_NAME,
            membership_price_cents=config.MEMBERSHIP_PRICE_CENTS,
        )


def main():
    wait_for_database()
    seed()


if __name__ == "__main__":
    main()
