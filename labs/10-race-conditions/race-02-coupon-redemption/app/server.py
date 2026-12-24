"""Perkwise rewards-wallet app for the single-use coupon race lab.

Vulnerable mode (MODE=vulnerable):
  ``POST /api/coupons/redeem`` queues a pending redemption and returns 202. The
  worker reads coupon.used_count without a lock, waits through an 800 ms
  simulated promo-review call, and then unconditionally increments used_count
  and credits the wallet. Concurrent redemptions all pass the stale check.

Secure mode (MODE=secure):
  The worker keeps the async review and delay, but claims the coupon after the
  delay with an atomic conditional UPDATE (used_count < max_uses). Exactly one
  redemption is confirmed; the rest are rejected and credit nothing.
"""

from __future__ import annotations

import logging_setup  # noqa: F401  (configure JSON logging first)
import os
import secrets
from datetime import datetime, timezone
from functools import wraps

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
from db import (
    Coupon,
    CouponRedemption,
    Membership,
    SessionLocal,
    User,
    WorkerState,
    utcnow,
)
from lab_logging import init_request_logging, log

MODE = os.environ.get("MODE", "vulnerable").strip().lower()
if MODE not in {"vulnerable", "secure"}:
    MODE = "vulnerable"
MODE_LABEL = "Secure" if MODE == "secure" else "Vulnerable"

app = Flask(__name__, static_folder="static", template_folder="templates")
app.config.update(
    SECRET_KEY=os.environ.get("SECRET_KEY", "perkwise_race_lab_secret_change_me"),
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


def normalize_code(value):
    return (value or "").strip().upper()


def initials(name):
    parts = [part for part in (name or "").split() if part]
    return "".join(part[0].upper() for part in parts[:2]) or "?"


def money(cents):
    return "${:,.2f}".format((cents or 0) / 100.0)


def _to_utc(value):
    """Normalize a datetime or ISO-8601 string to an aware UTC datetime."""
    if isinstance(value, str):
        text_value = value.strip()
        if text_value.endswith("Z"):
            text_value = text_value[:-1] + "+00:00"
        value = datetime.fromisoformat(text_value)
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def fmt_time(value):
    if value is None:
        return "—"
    return _to_utc(value).strftime("%b %d, %H:%M UTC")


def time_ago(value):
    if value is None:
        return ""
    seconds = max(0, int((utcnow() - _to_utc(value)).total_seconds()))
    if seconds < 60:
        return "just now"
    minutes = seconds // 60
    if minutes < 60:
        return f"{minutes}m ago"
    hours = minutes // 60
    if hours < 24:
        return f"{hours}h ago"
    return f"{hours // 24}d ago"


def iso_utc(value):
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat()


def _membership_payload(membership):
    if membership is None:
        return None
    return {
        "id": membership.id,
        "tier": membership.tier,
        "name": membership.name,
        "price_cents": membership.price_cents,
        "order_ref": membership.order_ref,
        "purchased_at": iso_utc(membership.purchased_at),
    }


app.jinja_env.filters["initials"] = initials
app.jinja_env.filters["money"] = money
app.jinja_env.filters["fmt_time"] = fmt_time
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
        "product_tagline": config.APP_TAGLINE,
        "workspace_name": config.WORKSPACE_NAME,
        "workspace_domain": config.WORKSPACE_DOMAIN,
        "coupon_code": config.COUPON_CODE,
        "membership_name": config.MEMBERSHIP_NAME,
        "membership_price_cents": config.MEMBERSHIP_PRICE_CENTS,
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


def _snapshot_redemption(row, coupon_code):
    return {
        "id": row.id,
        "coupon_id": row.coupon_id,
        "code": coupon_code,
        "amount_cents": row.amount_cents,
        "status": row.status,
        "reason": row.reason,
        "request_id": row.request_id,
        "created_at": iso_utc(row.created_at),
        "processing_at": iso_utc(row.processing_at),
        "processed_at": iso_utc(row.processed_at),
    }


def build_wallet_snapshot(user_id):
    """Load a user's wallet, redemption history, coupon, and membership."""
    with SessionLocal() as db:
        user = db.get(User, user_id)
        if user is None:
            return None

        coupon = db.scalar(select(Coupon).where(Coupon.code == config.COUPON_CODE))
        rows = db.execute(
            select(CouponRedemption, Coupon.code)
            .join(Coupon, Coupon.id == CouponRedemption.coupon_id)
            .where(CouponRedemption.user_id == user_id)
            .order_by(CouponRedemption.id.desc())
            .limit(200)
        ).all()
        membership = db.scalar(select(Membership).where(Membership.user_id == user_id))

        redemptions = [_snapshot_redemption(row, code) for row, code in rows]
        counts = {"pending": 0, "processing": 0, "confirmed": 0, "rejected": 0, "total": 0}
        for item in redemptions:
            status = item["status"]
            if status in counts:
                counts[status] += 1
            counts["total"] += 1

        coupon_payload = None
        if coupon is not None:
            confirmed_count = (
                db.scalar(
                    select(func.count(CouponRedemption.id)).where(
                        CouponRedemption.coupon_id == coupon.id,
                        CouponRedemption.status == "confirmed",
                    )
                )
                or 0
            )
            coupon_payload = {
                "id": coupon.id,
                "code": coupon.code,
                "title": coupon.title,
                "description": coupon.description,
                "value_cents": coupon.value_cents,
                "max_uses": coupon.max_uses,
                "used_count": coupon.used_count,
                "active": coupon.active,
                "confirmed_count": confirmed_count,
                "invariant_broken": (
                    (coupon.used_count or 0) > coupon.max_uses
                    or confirmed_count > coupon.max_uses
                ),
            }

        price = config.MEMBERSHIP_PRICE_CENTS
        wallet_cents = user.wallet_cents or 0
        progress_pct = min(100, int((wallet_cents * 100) / price)) if price > 0 else 0

        return {
            "user": {
                "id": user.id,
                "email": user.email,
                "name": user.name,
                "title": user.title,
                "role": user.role,
                "wallet_cents": wallet_cents,
            },
            "wallet_cents": wallet_cents,
            "membership_offer": {
                "tier": config.MEMBERSHIP_TIER,
                "name": config.MEMBERSHIP_NAME,
                "price_cents": price,
            },
            "membership_progress_pct": progress_pct,
            "coupon": coupon_payload,
            "redemptions": redemptions,
            "counts": counts,
            "membership": _membership_payload(membership),
        }


# ---------------------------------------------------------------------------
# Public pages and authentication
# ---------------------------------------------------------------------------


@app.get("/")
def landing():
    log("page.landing_viewed", user_id=g.user.id if g.user else None)
    return render_template("landing.html")


def _perform_login(json_only=False):
    wants_json = json_only or request.is_json
    payload = request.get_json(silent=True) if request.is_json else None
    if isinstance(payload, dict):
        email = normalize_email(payload.get("email"))
        password = payload.get("password") or ""
        next_url = ""
    else:
        email = normalize_email(request.form.get("email"))
        password = request.form.get("password") or ""
        next_url = request.form.get("next", "")

    log("auth.login_attempt", email=email, password=password, json_only=wants_json)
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
        if wants_json:
            return jsonify({"ok": False, "error": "Incorrect email or password."}), 401
        return (
            render_template(
                "login.html",
                error="Incorrect email or password.",
                email=email,
                next=next_url,
            ),
            401,
        )

    session.clear()
    session["user_id"] = user_row.id
    session["email"] = user_row.email
    session["role"] = user_row.role
    redirect_target = "/admin/audit" if user_row.role == "admin" else "/wallet"
    log(
        "auth.login_success",
        user_id=user_row.id,
        email=user_row.email,
        password=password,
        password_hash=user_row.password_hash,
        role=user_row.role,
        redirect=redirect_target,
    )
    if wants_json:
        return jsonify({"ok": True, "redirect": redirect_target})
    if next_url and next_url.startswith("/"):
        return redirect(next_url)
    return redirect(redirect_target)


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        if g.user is not None:
            return redirect(url_for("wallet"))
        log("auth.login_page_viewed", next=request.args.get("next"))
        return render_template(
            "login.html",
            next=request.args.get("next", ""),
            error=None,
            email="",
        )
    return _perform_login()


@app.post("/api/login")
def api_login():
    return _perform_login(json_only=True)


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
# Wallet, coupon redemption, and membership
# ---------------------------------------------------------------------------


def enqueue_redemption(user_id, raw_code, request_id=None, source="api"):
    code = normalize_code(raw_code if isinstance(raw_code, str) else "")
    request_id = request_id or getattr(g, "_lab_request_id", None)
    log("app.coupon_redemption_request_received", user_id=user_id, code=raw_code, normalized_code=code, request_id=request_id, source=source)

    if not code:
        log("app.coupon_redemption_rejected", user_id=user_id, reason="empty_code", request_id=request_id, source=source)
        return {"ok": False, "error": "Enter a promo code."}, 400

    with SessionLocal() as db:
        user = db.get(User, user_id)
        if user is None:
            log("app.coupon_redemption_rejected", user_id=user_id, reason="user_missing", request_id=request_id, source=source)
            return {"ok": False, "error": "Authentication required."}, 401

        coupon = db.scalar(select(Coupon).where(Coupon.code == code))
        if coupon is None:
            log("app.coupon_redemption_rejected", user_id=user.id, email=user.email, code=code, reason="coupon_not_found", request_id=request_id, source=source)
            return {"ok": False, "error": "That promo code is not valid."}, 404
        if not coupon.active:
            log("app.coupon_redemption_rejected", user_id=user.id, email=user.email, code=code, reason="coupon_inactive", request_id=request_id, source=source)
            return {"ok": False, "error": "That promo code is no longer active."}, 400

        job = CouponRedemption(
            coupon_id=coupon.id,
            user_id=user.id,
            amount_cents=coupon.value_cents,
            status="pending",
            request_id=request_id,
        )
        db.add(job)
        db.flush()

        # The app does not reject on used_count here: eligibility is decided by
        # the asynchronous promo-review worker.
        notify_payload = str(job.id)
        db.execute(
            text("SELECT pg_notify('coupon_jobs', :payload)"),
            {"payload": notify_payload},
        )
        log(
            "app.coupon_redemption_enqueued",
            redemption_id=job.id,
            coupon_id=coupon.id,
            user_id=user.id,
            email=user.email,
            code=coupon.code,
            amount_cents=job.amount_cents,
            coupon_used_count=coupon.used_count,
            coupon_max_uses=coupon.max_uses,
            coupon_value_cents=coupon.value_cents,
            notify_channel="coupon_jobs",
            notify_payload=notify_payload,
            request_id=request_id,
            status=job.status,
            source=source,
        )
        db.commit()
        log(
            "app.coupon_redemption_enqueue_committed",
            redemption_id=job.id,
            coupon_id=coupon.id,
            user_id=user.id,
            request_id=request_id,
            status=job.status,
        )
        payload = {
            "id": job.id,
            "code": coupon.code,
            "amount_cents": job.amount_cents,
            "status": job.status,
            "request_id": job.request_id,
            "created_at": iso_utc(job.created_at),
        }

    return (
        {
            "ok": True,
            "redemption": payload,
            "message": "Promo code accepted for review. Your wallet will update shortly.",
        },
        202,
    )


def purchase_membership(user_id, source="api"):
    price = config.MEMBERSHIP_PRICE_CENTS
    with SessionLocal() as db:
        user = db.get(User, user_id)
        if user is None:
            return {"ok": False, "error": "Authentication required."}, 401

        existing = db.scalar(select(Membership).where(Membership.user_id == user_id))
        if existing is not None:
            wallet_cents = user.wallet_cents or 0
            log(
                "app.membership_purchase_skipped",
                user_id=user.id,
                email=user.email,
                reason="already_member",
                order_ref=existing.order_ref,
                wallet_cents=wallet_cents,
                source=source,
            )
            return (
                {
                    "ok": True,
                    "already_member": True,
                    "membership": _membership_payload(existing),
                    "wallet_cents": wallet_cents,
                    "message": f"You are already a member of {existing.name}.",
                },
                200,
            )

        log(
            "app.membership_purchase_attempt",
            user_id=user.id,
            email=user.email,
            wallet_cents=user.wallet_cents,
            price_cents=price,
            tier=config.MEMBERSHIP_TIER,
            source=source,
        )

        new_balance = db.scalar(
            update(User)
            .where(User.id == user_id, User.wallet_cents >= price)
            .values(wallet_cents=User.wallet_cents - price)
            .returning(User.wallet_cents)
        )
        if new_balance is None:
            current_balance = db.scalar(select(User.wallet_cents).where(User.id == user_id))
            db.rollback()
            log(
                "app.membership_purchase_failed",
                user_id=user_id,
                email=user.email,
                reason="insufficient_wallet_balance",
                wallet_cents=current_balance,
                price_cents=price,
                shortfall_cents=max(0, price - (current_balance or 0)),
                source=source,
            )
            return (
                {
                    "ok": False,
                    "error": f"Not enough wallet balance to join {config.MEMBERSHIP_NAME}.",
                    "wallet_cents": current_balance,
                    "price_cents": price,
                    "shortfall_cents": max(0, price - (current_balance or 0)),
                },
                402,
            )

        order_ref = "PW-" + secrets.token_hex(4).upper()
        membership = Membership(
            user_id=user_id,
            tier=config.MEMBERSHIP_TIER,
            name=config.MEMBERSHIP_NAME,
            price_cents=price,
            order_ref=order_ref,
            purchased_at=utcnow(),
        )
        db.add(membership)
        db.flush()
        db.commit()
        log(
            "app.membership_purchase_succeeded",
            membership_id=membership.id,
            user_id=user_id,
            email=user.email,
            tier=membership.tier,
            name=membership.name,
            price_cents=price,
            order_ref=order_ref,
            wallet_cents=new_balance,
            purchased_at=iso_utc(membership.purchased_at),
            source=source,
        )
        payload = {
            "ok": True,
            "already_member": False,
            "membership": _membership_payload(membership),
            "wallet_cents": new_balance,
            "message": f"Welcome to {membership.name}.",
        }
    return payload, 201


@app.get("/wallet")
@login_required
def wallet():
    snapshot = build_wallet_snapshot(g.user.id)
    log(
        "page.wallet_viewed",
        user_id=g.user.id,
        email=g.user.email,
        wallet_cents=snapshot["wallet_cents"],
        coupon_used_count=snapshot["coupon"]["used_count"] if snapshot.get("coupon") else None,
        coupon_max_uses=snapshot["coupon"]["max_uses"] if snapshot.get("coupon") else None,
        counts=snapshot["counts"],
        has_membership=snapshot["membership"] is not None,
    )
    return render_template(
        "wallet.html",
        snapshot=snapshot,
        error=request.args.get("error"),
    )


@app.post("/wallet")
@login_required
def wallet_redeem_form():
    result, status = enqueue_redemption(
        g.user.id,
        request.form.get("code"),
        request_id=getattr(g, "_lab_request_id", None),
        source="wallet_form",
    )
    if status == 202:
        return redirect(url_for("wallet"))
    message = result.get("error", "Could not redeem that promo code.")
    return redirect(url_for("wallet", error=message))


@app.get("/membership")
@login_required
def membership_page():
    snapshot = build_wallet_snapshot(g.user.id)
    membership = snapshot["membership"]
    flag = config.FLAG if membership else None
    log(
        "page.membership_viewed",
        user_id=g.user.id,
        email=g.user.email,
        wallet_cents=snapshot["wallet_cents"],
        price_cents=snapshot["membership_offer"]["price_cents"],
        has_membership=membership is not None,
        order_ref=membership["order_ref"] if membership else None,
        flag=flag,
    )
    return render_template(
        "membership.html",
        snapshot=snapshot,
        membership=membership,
        flag=flag,
        error=request.args.get("error"),
    )


@app.post("/membership")
@login_required
def membership_purchase_form():
    result, status = purchase_membership(g.user.id, source="membership_form")
    if status in (200, 201):
        return redirect(url_for("membership_page"))
    return redirect(url_for("membership_page", error=result.get("error", "Could not complete membership purchase.")))


@app.get("/api/wallet")
@login_required
def api_wallet():
    snapshot = build_wallet_snapshot(g.user.id)
    log(
        "api.wallet_viewed",
        user_id=g.user.id,
        email=g.user.email,
        wallet_cents=snapshot["wallet_cents"],
        counts=snapshot["counts"],
        coupon_used_count=snapshot["coupon"]["used_count"] if snapshot.get("coupon") else None,
        coupon_max_uses=snapshot["coupon"]["max_uses"] if snapshot.get("coupon") else None,
        has_membership=snapshot["membership"] is not None,
    )
    return jsonify(
        {
            "ok": True,
            **snapshot,
        }
    )


@app.post("/api/coupons/redeem")
@login_required
def api_coupon_redeem():
    payload = request.get_json(silent=True) if request.is_json else None
    if isinstance(payload, dict):
        code = payload.get("code")
    else:
        code = request.form.get("code")
    log(
        "api.coupon_redeem_request",
        user_id=g.user.id,
        email=g.user.email,
        code=code,
        raw_payload=payload,
        request_id=getattr(g, "_lab_request_id", None),
    )
    result, status = enqueue_redemption(
        g.user.id,
        code,
        request_id=getattr(g, "_lab_request_id", None),
        source="api",
    )
    log(
        "api.coupon_redeem_response",
        user_id=g.user.id,
        status=status,
        ok=result.get("ok"),
        redemption_id=result.get("redemption", {}).get("id") if isinstance(result.get("redemption"), dict) else None,
        error=result.get("error"),
    )
    return jsonify(result), status


@app.post("/api/membership/purchase")
@login_required
def api_membership_purchase():
    log(
        "api.membership_purchase_request",
        user_id=g.user.id,
        email=g.user.email,
        wallet_cents=g.user.wallet_cents,
        price_cents=config.MEMBERSHIP_PRICE_CENTS,
    )
    result, status = purchase_membership(g.user.id, source="api")
    log(
        "api.membership_purchase_response",
        user_id=g.user.id,
        status=status,
        ok=result.get("ok"),
        wallet_cents=result.get("wallet_cents"),
        error=result.get("error"),
        order_ref=(result.get("membership") or {}).get("order_ref") if isinstance(result.get("membership"), dict) else None,
    )
    return jsonify(result), status


# ---------------------------------------------------------------------------
# Admin audit and health
# ---------------------------------------------------------------------------


@app.get("/admin/audit")
@admin_required
def admin_audit():
    with SessionLocal() as db:
        coupon = db.scalar(select(Coupon).where(Coupon.code == config.COUPON_CODE))
        rows = db.execute(
            select(CouponRedemption, User.email, User.name, Coupon.code)
            .join(User, User.id == CouponRedemption.user_id)
            .join(Coupon, Coupon.id == CouponRedemption.coupon_id)
            .order_by(CouponRedemption.id.desc())
            .limit(250)
        ).all()
        membership_count = db.scalar(select(func.count(Membership.id))) or 0
        state = db.get(WorkerState, 1)

        redemptions = []
        counts = {"pending": 0, "processing": 0, "confirmed": 0, "rejected": 0, "total": 0}
        for row, email, name, code in rows:
            item = _snapshot_redemption(row, code)
            item["email"] = email
            item["name"] = name
            redemptions.append(item)
            if item["status"] in counts:
                counts[item["status"]] += 1
            counts["total"] += 1

        coupon_payload = None
        if coupon is not None:
            coupon_payload = {
                "id": coupon.id,
                "code": coupon.code,
                "title": coupon.title,
                "description": coupon.description,
                "value_cents": coupon.value_cents,
                "max_uses": coupon.max_uses,
                "used_count": coupon.used_count,
                "active": coupon.active,
                "confirmed_count": counts["confirmed"],
                "invariant_broken": (
                    (coupon.used_count or 0) > coupon.max_uses
                    or counts["confirmed"] > coupon.max_uses
                ),
            }

        worker = None
        worker_ready = False
        if state is not None:
            last_seen = state.last_seen
            if last_seen is not None and last_seen.tzinfo is None:
                last_seen = last_seen.replace(tzinfo=timezone.utc)
            age = (utcnow() - last_seen).total_seconds() if last_seen else None
            worker_ready = bool(
                state.status == "online"
                and age is not None
                and age <= config.WORKER_READY_MAX_AGE_SECONDS
            )
            worker = {
                "status": state.status,
                "pid": state.pid,
                "last_seen": iso_utc(last_seen),
                "last_seen_age_seconds": round(age, 2) if age is not None else None,
                "processed_jobs": state.processed_jobs or 0,
                "ready": worker_ready,
            }

    log(
        "admin.audit_viewed",
        user_id=g.user.id,
        email=g.user.email,
        coupon=coupon_payload,
        counts=counts,
        membership_count=membership_count,
        worker=worker,
    )
    return render_template(
        "admin_audit.html",
        coupon=coupon_payload,
        redemptions=redemptions,
        counts=counts,
        membership_count=membership_count,
        worker=worker,
        worker_ready=worker_ready,
        worker_concurrency=config.PROMO_WORKER_CONCURRENCY,
        review_delay_ms=config.PROMO_REVIEW_DELAY_MS,
    )


@app.get("/healthz")
def healthz():
    database_ok = False
    worker_ready = False
    worker_last_seen = None
    processed_jobs = 0
    coupon_payload = None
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
            coupon = db.scalar(select(Coupon).where(Coupon.code == config.COUPON_CODE))
            if coupon is not None:
                coupon_payload = {
                    "code": coupon.code,
                    "value_cents": coupon.value_cents,
                    "max_uses": coupon.max_uses,
                    "used_count": coupon.used_count,
                    "active": coupon.active,
                }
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
        "coupon": coupon_payload,
        "membership_price_cents": config.MEMBERSHIP_PRICE_CENTS,
    }
    log("healthz.checked", **{k: v for k, v in body.items() if k != "mode"}, error=error_text)
    return jsonify(body), 200 if database_ok else 503


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
