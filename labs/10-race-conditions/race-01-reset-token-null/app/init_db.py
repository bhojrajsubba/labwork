"""Create the schema and seed OrbitDesk's synthetic workspace data."""

from __future__ import annotations

import logging_setup  # noqa: F401
import time
from datetime import timedelta

from sqlalchemy import func, select
from werkzeug.security import generate_password_hash

import config
from db import Base, SessionLocal, Ticket, User, WorkerState, engine, utcnow
from lab_logging import log


def wait_for_database(attempts=45, delay=1.0):
    for attempt in range(1, attempts + 1):
        try:
            with engine.connect() as connection:
                connection.execute(func.now().select())
            log("db.ready", attempt=attempt)
            return
        except Exception as error:
            log(
                "db.waiting",
                level=20,
                attempt=attempt,
                error=repr(error),
            )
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
                )

            for ticket in config.SEED_TICKETS:
                row = Ticket(
                    subject=ticket["subject"],
                    requester=ticket["requester"],
                    requester_email=ticket["requester_email"],
                    priority=ticket["priority"],
                    status=ticket["status"],
                    category=ticket["category"],
                    assignee=ticket["assignee"],
                    updated_at=now - timedelta(hours=ticket["hours_ago"]),
                )
                db.add(row)
            db.flush()
            log("db.seed_tickets", count=len(config.SEED_TICKETS))
        else:
            log("db.seed_skipped", existing_users=user_count)

        state = db.get(WorkerState, 1)
        if state is None:
            state = WorkerState(id=1, last_seen=now, status="offline", pid=0, processed_jobs=0)
            db.add(state)
            log("db.seed_worker_state")
        db.commit()
        log("db.seed_complete")


def main():
    wait_for_database()
    seed()


if __name__ == "__main__":
    main()
