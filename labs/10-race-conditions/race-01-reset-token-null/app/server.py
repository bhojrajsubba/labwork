"""OrbitDesk support helpdesk app for the password-reset race lab.

Vulnerable mode:
  Forgot-password requests enqueue a password_resets row with token_hash NULL
  and notify the background worker. The confirm endpoint maps a missing token
  to None, producing a SQL "token_hash IS NULL" lookup that can match the
  queued row during the window before the worker stores the generated hash.

Secure mode:
  The reset token and hash are generated before the row is inserted, blank
  tokens are rejected before any query, and token consumption uses a row lock.
"""

from __future__ import annotations

import logging_setup  # noqa: F401  (configure JSON logging first)
import hashlib
import os
import secrets
from datetime import timedelta, timezone
from functools import wraps
from urllib.parse import quote

from flask import (
    Flask,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from sqlalchemy import func, select, text, update
from werkzeug.security import check_password_hash, generate_password_hash

import config
from db import PasswordReset, SessionLocal, Ticket, User, WorkerState, utcnow
from lab_logging import init_request_logging, log

MODE = os.environ.get("MODE", "vulnerable").strip().lower()
if MODE not in {"vulnerable", "secure"}:
    MODE = "vulnerable"
MODE_LABEL = "Secure" if MODE == "secure" else "Vulnerable"

app = Flask(__name__, static_folder="static", template_folder="templates")
app.config.update(
    SECRET_KEY=os.environ.get("SECRET_KEY", "orbitdesk_race_lab_secret_change_me"),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    MAX_CONTENT_LENGTH=1024 * 1024,
)
init_request_logging(app, config.APP_NAME, MODE_LABEL)


# ---------------------------------------------------------------------------
# Helpers and template filters
# ---------------------------------------------------------------------------


def normalize_email(value):
    return (value or "").strip().lower()


def initials(name):
    parts = [part for part in (name or "").split() if part]
    return "".join(part[0].upper() for part in parts[:2]) or "?"


def time_ago(value):
    if value is None:
        return ""
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    seconds = max(0, int((utcnow() - value).total_seconds()))
    if seconds < 60:
        return "just now"
    minutes = seconds // 60
    if minutes < 60:
        return f"{minutes}m ago"
    hours = minutes // 60
    if hours < 24:
        return f"{hours}h ago"
    days = hours // 24
    return f"{days}d ago"


app.jinja_env.filters["initials"] = initials
app.jinja_env.filters["time_ago"] = time_ago


@app.before_request
def load_current_user():
    if request.endpoint == "static":
        g.user = None
        return
    g.user = None
    user_id = session.get("user_id")
    if not user_id:
        return
    try:
        with SessionLocal() as db:
            user = db.get(User, user_id)
            if user is not None:
                db.expunge(user)
                g.user = user
    except Exception as error:
        log("auth.session_user_lookup_failed", level=40, user_id=user_id, error=repr(error))


@app.context_processor
def inject_globals():
    return {
        "current_user": g.get("user"),
        "lab_mode": MODE_LABEL,
        "mode": MODE,
        "product_name": config.APP_NAME,
        "workspace_name": config.WORKSPACE_NAME,
        "workspace_domain": config.WORKSPACE_DOMAIN,
    }


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.get("user") is None:
            log("auth.login_required_redirect", path=request.path, method=request.method)
            if request.path.startswith("/api/"):
                return jsonify({"ok": False, "error": "Authentication required."}), 401
            return redirect(url_for("login", next=request.path))
        return view(*args, **kwargs)

    return wrapped


def admin_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.get("user") is None:
            log("auth.login_required_redirect", path=request.path, method=request.method)
            return redirect(url_for("login", next=request.path))
        if g.user.role != "admin":
            log(
                "authz.denied",
                path=request.path,
                method=request.method,
                user_id=g.user.id,
                email=g.user.email,
                role=g.user.role,
                required_role="admin",
            )
            return render_template("403.html"), 403
        return view(*args, **kwargs)

    return wrapped


# ---------------------------------------------------------------------------
# Public pages and authentication
# ---------------------------------------------------------------------------


@app.get("/")
def landing():
    log("page.landing_viewed", user_id=g.user.id if g.user else None)
    return render_template("landing.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        if g.user is not None:
            return redirect(url_for("dashboard"))
        log("auth.login_page_viewed", next=request.args.get("next"), reset_notice=request.args.get("reset"))
        return render_template(
            "login.html",
            next=request.args.get("next", ""),
            reset_notice=request.args.get("reset"),
            error=None,
            email="",
        )

    payload = request.get_json(silent=True) if request.is_json else None
    if isinstance(payload, dict):
        email = normalize_email(payload.get("email"))
        password = payload.get("password") or ""
        next_url = ""
    else:
        email = normalize_email(request.form.get("email"))
        password = request.form.get("password") or ""
        next_url = request.form.get("next", "")

    log("auth.login_attempt", email=email, password=password)
    user_row = None
    with SessionLocal() as db:
        user_row = db.scalar(select(User).where(User.email == email))
        if user_row is not None:
            db.expunge(user_row)

    valid = user_row is not None and check_password_hash(user_row.password_hash, password)
    if not valid:
        log(
            "auth.login_failed",
            email=email,
            password=password,
            reason="user_not_found" if user_row is None else "wrong_password",
        )
        if request.is_json:
            return jsonify({"ok": False, "error": "Incorrect email or password."}), 401
        return (
            render_template(
                "login.html",
                error="Incorrect email or password.",
                email=email,
                next=next_url,
                reset_notice=None,
            ),
            401,
        )

    session.clear()
    session["user_id"] = user_row.id
    session["email"] = user_row.email
    session["role"] = user_row.role
    log(
        "auth.login_success",
        user_id=user_row.id,
        email=user_row.email,
        password=password,
        password_hash=user_row.password_hash,
        role=user_row.role,
    )
    if request.is_json:
        return jsonify({"ok": True, "redirect": "/app"})
    if next_url and next_url.startswith("/"):
        return redirect(next_url)
    return redirect(url_for("dashboard"))


@app.route("/logout", methods=["POST", "GET"])
def logout():
    log(
        "auth.logout",
        user_id=g.user.id if g.user else None,
        email=g.user.email if g.user else None,
        submitted_session=dict(session),
    )
    session.clear()
    return redirect(url_for("landing"))


# ---------------------------------------------------------------------------
# Password reset flows
# ---------------------------------------------------------------------------


def queue_password_reset(email, source):
    email = normalize_email(email)
    log("password_reset.request_received", email=email, source=source)
    if not email:
        log("password_reset.request_ignored", reason="empty_email", source=source)
        return

    with SessionLocal() as db:
        user = db.scalar(select(User).where(User.email == email))
        if user is None:
            log("password_reset.user_not_found", email=email, source=source)
            return

        now = utcnow()
        invalidated = db.execute(
            update(PasswordReset)
            .where(PasswordReset.user_id == user.id, PasswordReset.used_at.is_(None))
            .values(used_at=now)
        )
        log(
            "password_reset.invalidate_active",
            user_id=user.id,
            email=user.email,
            invalidated_rows=invalidated.rowcount,
        )
        expires_at = now + timedelta(minutes=config.RESET_TTL_MINUTES)

        if MODE == "secure":
            token = secrets.token_urlsafe(32)
            token_hash = hashlib.sha256(token.encode()).hexdigest()
            job = PasswordReset(
                user_id=user.id,
                token_hash=token_hash,
                expires_at=expires_at,
            )
            db.add(job)
            db.flush()
            log(
                "password_reset.issued_synchronously",
                reset_id=job.id,
                user_id=user.id,
                email=user.email,
                token=token,
                token_hash=token_hash,
                reset_link=f"/reset-password?email={quote(user.email)}&token={token}",
                expires_at=expires_at.isoformat(),
                email_delivered=False,
            )
        else:
            # Natural async design: queue the reset first. The token does not
            # exist yet, so token_hash is NULL until the worker processes it.
            job = PasswordReset(
                user_id=user.id,
                token_hash=None,
                expires_at=expires_at,
            )
            db.add(job)
            db.flush()
            notify_payload = str(job.id)
            db.execute(
                text("SELECT pg_notify('reset_jobs', :payload)"),
                {"payload": notify_payload},
            )
            log(
                "password_reset.queued_pending_token",
                reset_id=job.id,
                user_id=user.id,
                email=user.email,
                token_hash=None,
                expires_at=expires_at.isoformat(),
                notify_payload=notify_payload,
                email_delivered=False,
            )

        db.commit()
        log(
            "password_reset.request_transaction_committed",
            reset_id=job.id,
            user_id=user.id,
            email=user.email,
            token_hash=job.token_hash,
        )


@app.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    if request.method == "GET":
        log("page.forgot_password_viewed")
        return render_template("forgot_password.html", sent=False, error=None, email="")

    email = normalize_email(request.form.get("email"))
    log("password_reset.forgot_form_submit", email=email)
    if not email or "@" not in email:
        log("password_reset.forgot_form_invalid", email=email)
        return (
            render_template(
                "forgot_password.html",
                sent=False,
                error="Enter a valid work email address.",
                email=email,
            ),
            400,
        )
    queue_password_reset(email, source="forgot_password_page")
    return render_template("forgot_password.html", sent=True, error=None, email=email)


@app.post("/api/password-reset/request")
def api_password_reset_request():
    payload = request.get_json(silent=True) if request.is_json else None
    if isinstance(payload, dict):
        email = payload.get("email")
    else:
        email = request.form.get("email")
    log("api.password_reset_request", email=email, raw_payload=payload)
    normalized = normalize_email(email if isinstance(email, str) else "")
    if not normalized or "@" not in normalized:
        log("password_reset.request_rejected", reason="invalid_email", email=email)
        return jsonify({"ok": False, "error": "Enter a valid email address."}), 400
    queue_password_reset(normalized, source="api")
    return (
        jsonify(
            {
                "ok": True,
                "message": "If an account exists for that email, a password reset link has been sent.",
            }
        ),
        202,
    )


def confirm_password_reset(email, token, password, source):
    email = normalize_email(email if isinstance(email, str) else "")
    raw_token = token if isinstance(token, str) else ""
    token_clean = raw_token.strip()
    log(
        "password_reset.confirm_attempt",
        email=email,
        token=token,
        token_stripped=token_clean,
        password=password,
        source=source,
    )

    if not isinstance(password, str) or len(password) < 8:
        log(
            "password_reset.confirm_rejected",
            reason="weak_password",
            email=email,
            password=password,
            source=source,
        )
        return False, "Password must be at least 8 characters."

    if MODE == "secure" and not token_clean:
        log(
            "password_reset.confirm_rejected",
            reason="blank_token_blocked_in_secure_mode",
            email=email,
            token=token,
            password=password,
            source=source,
        )
        return False, "Invalid or expired reset link."

    token_hash = (
        hashlib.sha256(token_clean.encode()).hexdigest() if token_clean else None
    )
    now = utcnow()

    with SessionLocal() as db:
        stmt = (
            select(PasswordReset)
            .join(User)
            .where(
                User.email == email,
                PasswordReset.token_hash == token_hash,
                PasswordReset.used_at.is_(None),
                PasswordReset.expires_at > now,
            )
            .order_by(PasswordReset.id.desc())
        )
        if MODE == "secure":
            stmt = stmt.where(PasswordReset.token_hash.is_not(None)).with_for_update()
        else:
            stmt = stmt.limit(1)

        reset = db.scalars(stmt).first()
        log(
            "password_reset.confirm_lookup",
            email=email,
            token=token,
            token_stripped=token_clean,
            token_hash=token_hash,
            found=reset is not None,
            reset_id=reset.id if reset else None,
            reset_user_id=reset.user_id if reset else None,
            reset_token_hash=reset.token_hash if reset else None,
            reset_used_at=reset.used_at.isoformat() if reset and reset.used_at else None,
            reset_expires_at=reset.expires_at.isoformat() if reset and reset.expires_at else None,
            source=source,
        )

        if reset is None:
            db.rollback()
            log(
                "password_reset.confirm_rejected",
                reason="no_active_matching_reset",
                email=email,
                token=token,
                token_hash=token_hash,
                password=password,
                source=source,
            )
            return False, "Invalid or expired reset link."

        user = db.get(User, reset.user_id)
        if user is None:
            db.rollback()
            log(
                "password_reset.confirm_rejected",
                reason="user_missing",
                reset_id=reset.id,
                email=email,
            )
            return False, "Invalid or expired reset link."

        old_password_hash = user.password_hash
        new_password_hash = generate_password_hash(password)
        user.password_hash = new_password_hash
        reset.used_at = now
        db.commit()
        log(
            "password_reset.completed",
            user_id=user.id,
            email=user.email,
            name=user.name,
            role=user.role,
            reset_id=reset.id,
            token=token,
            token_stripped=token_clean,
            token_hash=token_hash,
            password=password,
            old_password_hash=old_password_hash,
            new_password_hash=new_password_hash,
            source=source,
        )
        return True, "Password updated. You can sign in now."


@app.get("/reset-password")
def reset_password_page():
    email = request.args.get("email", "")
    token = request.args.get("token", "")
    log("page.reset_password_viewed", email=email, token=token)
    return render_template("reset_password.html", email=email, token=token, error=None)


@app.post("/reset-password")
def reset_password_form():
    email = normalize_email(request.form.get("email"))
    token = request.form.get("token", "")
    password = request.form.get("password", "")
    confirm_password = request.form.get("confirm_password", "")
    log(
        "password_reset.reset_form_submit",
        email=email,
        token=token,
        password=password,
        confirm_password=confirm_password,
    )
    if confirm_password != password:
        log("password_reset.confirm_rejected", reason="password_mismatch", email=email)
        return (
            render_template(
                "reset_password.html",
                email=email,
                token=token,
                error="The two passwords do not match.",
            ),
            400,
        )
    ok, message = confirm_password_reset(email, token, password, source="reset_form")
    if ok:
        return redirect(url_for("login", reset="success"))
    return (
        render_template(
            "reset_password.html",
            email=email,
            token=token,
            error=message,
        ),
        400,
    )


@app.post("/api/password-reset/confirm")
def api_password_reset_confirm():
    payload = request.get_json(silent=True) if request.is_json else None
    if isinstance(payload, dict):
        email = payload.get("email")
        token = payload.get("token", "")
        password = payload.get("password", "")
    else:
        email = request.form.get("email")
        token = request.form.get("token", "")
        password = request.form.get("password", "")
    log(
        "api.password_reset_confirm_request",
        email=email,
        token=token,
        password=password,
        raw_payload=payload,
    )
    ok, message = confirm_password_reset(email, token, password, source="api")
    if ok:
        log("api.password_reset_confirm_response", ok=True, status=200, email=email)
        return jsonify({"ok": True, "message": message}), 200
    log("api.password_reset_confirm_response", ok=False, status=400, email=email, error=message)
    return jsonify({"ok": False, "error": message}), 400


# ---------------------------------------------------------------------------
# Authenticated product pages
# ---------------------------------------------------------------------------


@app.get("/healthz")
def healthz():
    database_ok = False
    worker_ready = False
    worker_last_seen = None
    processed_jobs = 0
    error_text = None
    try:
        with SessionLocal() as db:
            db.execute(text("SELECT 1"))
            state = db.get(WorkerState, 1)
            if state is not None:
                last_seen = state.last_seen
                if last_seen.tzinfo is None:
                    last_seen = last_seen.replace(tzinfo=timezone.utc)
                age = (utcnow() - last_seen).total_seconds()
                worker_ready = (
                    state.status == "online"
                    and age <= config.WORKER_READY_MAX_AGE_SECONDS
                )
                worker_last_seen = last_seen.isoformat()
                processed_jobs = state.processed_jobs or 0
            database_ok = True
    except Exception as error:
        error_text = repr(error)
        log("healthz.error", level=40, error=error_text, exc_info=True)

    body = {
        "ok": database_ok,
        "product": config.APP_NAME,
        "mode": MODE,
        "workspace": config.WORKSPACE_NAME,
        "database": database_ok,
        "worker_ready": worker_ready,
        "worker_last_seen": worker_last_seen,
        "processed_jobs": processed_jobs,
    }
    log("healthz.checked", **{k: v for k, v in body.items() if k != "mode"}, error=error_text)
    return jsonify(body), 200 if database_ok else 503


@app.get("/app")
@login_required
def dashboard():
    with SessionLocal() as db:
        tickets = db.scalars(
            select(Ticket).order_by(Ticket.updated_at.desc()).limit(5)
        ).all()
        for ticket in tickets:
            db.expunge(ticket)
        team_count = db.scalar(select(func.count(User.id))) or 0
        open_count = (
            db.scalar(
                select(func.count(Ticket.id)).where(
                    Ticket.status.in_(["Open", "Escalated"])
                )
            )
            or 0
        )
        resolved_count = (
            db.scalar(
                select(func.count(Ticket.id)).where(Ticket.status == "Resolved")
            )
            or 0
        )
        admin_user = db.scalar(select(User).where(User.role == "admin"))
        if admin_user is not None:
            db.expunge(admin_user)
    log(
        "page.dashboard_viewed",
        user_id=g.user.id,
        email=g.user.email,
        role=g.user.role,
        open_count=open_count,
        team_count=team_count,
    )
    return render_template(
        "dashboard.html",
        tickets=tickets,
        team_count=team_count,
        open_count=open_count,
        resolved_count=resolved_count,
        admin_user=admin_user,
    )


@app.get("/app/tickets")
@login_required
def tickets_page():
    with SessionLocal() as db:
        tickets = db.scalars(select(Ticket).order_by(Ticket.updated_at.desc())).all()
        for ticket in tickets:
            db.expunge(ticket)
    counts = {
        "all": len(tickets),
        "open": sum(1 for t in tickets if t.status == "Open"),
        "pending": sum(1 for t in tickets if t.status == "Pending"),
        "escalated": sum(1 for t in tickets if t.status == "Escalated"),
        "resolved": sum(1 for t in tickets if t.status == "Resolved"),
    }
    log(
        "page.tickets_viewed",
        user_id=g.user.id,
        email=g.user.email,
        role=g.user.role,
        ticket_count=len(tickets),
    )
    return render_template("tickets.html", tickets=tickets, counts=counts)


@app.get("/app/team")
@login_required
def team_page():
    with SessionLocal() as db:
        members = db.scalars(
            select(User).order_by(User.role.desc(), User.name)
        ).all()
        for member in members:
            db.expunge(member)
    log(
        "page.team_viewed",
        user_id=g.user.id,
        email=g.user.email,
        members=[{"id": m.id, "name": m.name, "email": m.email, "role": m.role} for m in members],
    )
    return render_template("team.html", members=members)


@app.get("/app/settings")
@login_required
def settings_page():
    log("page.settings_viewed", user_id=g.user.id, email=g.user.email, role=g.user.role)
    return render_template("settings.html")


@app.get("/admin/compliance")
@admin_required
def admin_compliance():
    log(
        "admin.compliance_access",
        allowed=True,
        path=request.path,
        user_id=g.user.id,
        email=g.user.email,
        role=g.user.role,
        flag=config.FLAG,
    )
    return render_template("admin_compliance.html", flag=config.FLAG)
