#!/usr/bin/env python3
"""Meridian branding service used for the XXE SVG logo lab.

The application is intentionally small:

* session-based sign-in for a seeded workspace
* a realistic branding settings page with a logo upload
* a logo metadata extractor that reads an SVG's <title>
* an in-memory workspace so the uploaded logo survives page reloads

The only difference between the two lab modes is the SVG parser. Vulnerable
mode lets lxml resolve entities. Secure mode rejects DTDs and parses with
defusedxml.
"""

import io
import os
import re
import secrets
import threading
from datetime import datetime
from functools import wraps
from pathlib import Path

from flask import (
    Flask,
    abort,
    jsonify,
    redirect,
    render_template,
    request,
    send_from_directory,
    session,
    url_for,
)
from PIL import Image
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

import config

# ---------------------------------------------------------------------------
# Lab mode and application setup
# ---------------------------------------------------------------------------

MODE = os.environ.get("MODE", "vulnerable").strip().lower()
if MODE not in {"vulnerable", "secure"}:
    MODE = "vulnerable"

MODE_LABEL = "Secure" if MODE == "secure" else "Vulnerable"

MAX_LOGO_BYTES = 1024 * 1024
MAX_UPLOAD_REQUEST = 2 * 1024 * 1024
MAX_TITLE_CHARS = 64 * 1024
SVG_NS = "{http://www.w3.org/2000/svg}"

Image.MAX_IMAGE_PIXELS = 25_000_000

app = Flask(__name__, static_folder="static", template_folder="templates")
app.config.update(
    SECRET_KEY=os.environ.get("SECRET_KEY", "meridian_xxe_lab_secret_change_me"),
    MAX_CONTENT_LENGTH=MAX_UPLOAD_REQUEST,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
)

UPLOAD_DIR = Path(os.environ.get("UPLOAD_DIR", config.UPLOAD_DIR))
if not Path("/app").exists() and "UPLOAD_DIR" not in os.environ:
    # Convenience fallback when running the app outside its container.
    UPLOAD_DIR = Path(__file__).resolve().parent / "uploads"
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)

# ---------------------------------------------------------------------------
# Seeded workspace data
# ---------------------------------------------------------------------------

ATTACKER_EMAIL = "robin.vance@meridian.io"
ATTACKER_PASSWORD = "attacker123"
VICTIM_EMAIL = "alex.mercer@meridian.io"
VICTIM_PASSWORD = "P@sswordVictim2026!"

USERS = {
    ATTACKER_EMAIL: {
        "email": ATTACKER_EMAIL,
        "name": "Robin Vance",
        "role": "Workspace Admin",
        "plan": "Starter",
        "company": "Meridian Labs",
        "password_hash": generate_password_hash(ATTACKER_PASSWORD),
        "stats": {
            "monthlySpend": 73420.18,
            "activeCards": 18,
            "pendingApprovals": 4,
            "budgetUtilization": 41,
            "teamMembers": 24,
        },
    },
    VICTIM_EMAIL: {
        "email": VICTIM_EMAIL,
        "name": "Dr. Alex Mercer",
        "role": "Chief Financial Officer",
        "plan": "Enterprise",
        "company": "Meridian Labs",
        "password_hash": generate_password_hash(VICTIM_PASSWORD),
        "stats": {
            "monthlySpend": 184320.55,
            "activeCards": 42,
            "pendingApprovals": 7,
            "budgetUtilization": 68,
            "teamMembers": 96,
        },
    },
}

TRANSACTIONS = [
    {
        "vendor": "AWS",
        "category": "Cloud infrastructure",
        "card": "Virtual card 4421",
        "status": "Cleared",
        "date": "Dec 12",
        "amount": 12480.00,
    },
    {
        "vendor": "Stripe",
        "category": "Payment processing",
        "card": "Virtual card 8190",
        "status": "Cleared",
        "date": "Dec 11",
        "amount": 3480.50,
    },
    {
        "vendor": "Delta Air Lines",
        "category": "Travel",
        "card": "Corporate card 2044",
        "status": "Pending",
        "date": "Dec 10",
        "amount": 2145.80,
    },
    {
        "vendor": "Figma",
        "category": "Software",
        "card": "Virtual card 7712",
        "status": "Cleared",
        "date": "Dec 09",
        "amount": 684.00,
    },
    {
        "vendor": "Northwind Studio",
        "category": "Brand and design",
        "card": "Corporate card 2044",
        "status": "Cleared",
        "date": "Dec 08",
        "amount": 9200.00,
    },
]

WORKSPACE_LOCK = threading.Lock()
WORKSPACE = {
    "logo_url": "/static/meridian-mark.svg",
    "logo_title": "Meridian Labs",
    "logo_width": "160",
    "logo_height": "40",
    "logo_format": "svg",
    "updated_at": "Seeded with the Meridian mark",
    "last_filename": "meridian-mark.svg",
}


def workspace_snapshot():
    with WORKSPACE_LOCK:
        return dict(WORKSPACE)


def update_workspace(*, logo_url, title, width, height, logo_format, filename):
    with WORKSPACE_LOCK:
        WORKSPACE.update(
            logo_url=logo_url,
            logo_title=title,
            logo_width=str(width),
            logo_height=str(height),
            logo_format=logo_format,
            updated_at=datetime.now().strftime("%b %d, %Y at %H:%M"),
            last_filename=filename,
        )


# ---------------------------------------------------------------------------
# Authentication helpers
# ---------------------------------------------------------------------------


def current_user():
    email = session.get("user_email")
    if not email:
        return None
    return USERS.get(email)


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if current_user() is None:
            if request.path.startswith("/api/"):
                return jsonify({"ok": False, "error": "Authentication required."}), 401
            return redirect(url_for("login"))
        return view(*args, **kwargs)

    return wrapped


# ---------------------------------------------------------------------------
# Template helpers
# ---------------------------------------------------------------------------


def initials(name):
    parts = [part for part in (name or "").split() if part]
    if not parts:
        return "ML"
    if len(parts) == 1:
        return parts[0][:2].upper()
    return (parts[0][0] + parts[-1][0]).upper()


def first_name(name):
    return (name or "").split()[0]


@app.template_filter("money")
def money(value):
    return f"${value:,.2f}"


@app.context_processor
def inject_globals():
    return {
        "current_user": current_user(),
        "workspace": workspace_snapshot(),
        "lab_mode": MODE,
        "lab_mode_label": MODE_LABEL,
        "initials": initials,
        "first_name": first_name,
    }


# ---------------------------------------------------------------------------
# SVG metadata extraction - the vulnerable and secure implementations
# ---------------------------------------------------------------------------


class UnsafeXMLError(ValueError):
    """Raised when secure mode sees a DTD or an entity declaration."""


def _clean_dimension(value):
    if value is None:
        return None
    value = str(value).strip()
    if not value or len(value) > 24:
        return None
    if not re.fullmatch(r"[0-9]{1,8}(?:\.[0-9]{1,4})?(?:px|pt|em|rem|%)?", value):
        return None
    return value


def _dimensions_from_viewbox(root):
    view_box = (root.get("viewBox") or "").strip()
    parts = [part for part in re.split(r"[\s,]+", view_box) if part]
    if len(parts) != 4:
        return None, None
    try:
        width = float(parts[2])
        height = float(parts[3])
    except ValueError:
        return None, None
    if width <= 0 or height <= 0:
        return None, None
    return f"{width:g}", f"{height:g}"


def _svg_root_info(root):
    if root.tag not in (f"{SVG_NS}svg", "svg"):
        raise ValueError("The document root is not an SVG element.")

    width = _clean_dimension(root.get("width"))
    height = _clean_dimension(root.get("height"))
    if not width or not height:
        view_width, view_height = _dimensions_from_viewbox(root)
        width = width or view_width or "160"
        height = height or view_height or "40"

    title_el = root.find(f".//{SVG_NS}title")
    if title_el is None:
        title_el = root.find(".//title")

    title = ""
    if title_el is not None:
        title = "".join(title_el.itertext())
    title = title.replace("\x00", "").strip()
    if len(title) > MAX_TITLE_CHARS:
        title = title[:MAX_TITLE_CHARS] + "\n[title truncated]"

    return {
        "title": title,
        "width": width,
        "height": height,
        "format": "svg",
    }


def parse_svg_vulnerable(data):
    """Parse SVG with entity resolution enabled.

    This is the intentionally vulnerable branch. The parser is configured
    the way a well-meaning metadata extractor often is: it resolves entities
    so that harmless internal entities work, but it does not distinguish
    between an inline text entity and a SYSTEM entity pointing at a file.
    """

    from lxml import etree

    parser = etree.XMLParser(
        resolve_entities=True,
        no_network=True,
        load_dtd=False,
        huge_tree=False,
    )
    root = etree.fromstring(data, parser=parser)
    return _svg_root_info(root)


def parse_svg_secure(data):
    """Parse SVG after rejecting DTDs and entity declarations.

    defusedxml enforces the same policy, but checking explicitly lets the
    application return a clear product error instead of a parser exception.
    """

    import xml.etree.ElementTree as StdET

    from defusedxml import DefusedXmlException
    from defusedxml import ElementTree as DefusedET

    upper = data.upper()
    if b"<!DOCTYPE" in upper or b"<!ENTITY" in upper:
        raise UnsafeXMLError("Unsafe XML: DTDs and entities are not allowed.")

    try:
        root = DefusedET.fromstring(data, forbid_dtd=True)
    except (DefusedXmlException, StdET.ParseError):
        raise UnsafeXMLError("Unsafe XML: DTDs and entities are not allowed.")

    return _svg_root_info(root)


# ---------------------------------------------------------------------------
# Upload validation and image processing
# ---------------------------------------------------------------------------

MIME_TO_FORMAT = {
    "image/svg+xml": "svg",
    "image/png": "png",
    "image/jpeg": "jpeg",
}


def detect_format(data):
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if data.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    head = data[:2048].lstrip(b"\xef\xbb\xbf \t\r\n").lower()
    if head.startswith(b"<?xml") or b"<svg" in head:
        return "svg"
    return None


def process_raster(data):
    """Validate and re-encode a PNG/JPEG upload through Pillow."""

    with Image.open(io.BytesIO(data)) as probe:
        probe.verify()

    with Image.open(io.BytesIO(data)) as image:
        width, height = image.size
        if width < 1 or height < 1:
            raise ValueError("The image has invalid dimensions.")
        if width * height > Image.MAX_IMAGE_PIXELS:
            raise ValueError("The image is too large.")
        image = image.convert("RGBA")
        image.thumbnail((900, 900), Image.LANCZOS)
        output = io.BytesIO()
        image.save(output, format="PNG", optimize=True)
        stored = output.getvalue()

    return {
        "title": "",
        "width": width,
        "height": height,
        "format": "png",
        "stored": stored,
        "extension": "png",
    }


def api_error(message, status=400):
    return jsonify({"ok": False, "error": message}), status


# ---------------------------------------------------------------------------
# Product pages
# ---------------------------------------------------------------------------


@app.get("/")
def index():
    return render_template("landing.html", logged_in=current_user() is not None)


@app.route("/login", methods=["GET", "POST"])
def login():
    if current_user() is not None:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        email = (request.form.get("email") or "").strip().lower()
        password = request.form.get("password") or ""
        user = USERS.get(email)

        if user is not None and check_password_hash(user["password_hash"], password):
            session.clear()
            session["user_email"] = email
            return redirect(url_for("dashboard"))

        return (
            render_template(
                "login.html",
                error="That email and password combination is not recognized.",
            ),
            401,
        )

    return render_template("login.html")


@app.get("/logout")
def logout():
    session.clear()
    return redirect(url_for("index"))


@app.get("/dashboard")
@login_required
def dashboard():
    return render_template(
        "dashboard.html",
        user=current_user(),
        transactions=TRANSACTIONS,
        page="dashboard",
    )


@app.get("/settings/branding")
@login_required
def branding_settings():
    return render_template(
        "settings_branding.html",
        user=current_user(),
        page="branding",
    )


# ---------------------------------------------------------------------------
# Logo API
# ---------------------------------------------------------------------------


@app.post("/api/branding/logo")
@login_required
def upload_logo():
    upload = request.files.get("logo")
    if upload is None or not upload.filename:
        return api_error("Choose a PNG, JPEG, or SVG file to upload.")

    data = upload.stream.read(MAX_LOGO_BYTES + 1)
    if not data:
        return api_error("The uploaded file is empty.")
    if len(data) > MAX_LOGO_BYTES:
        return api_error("The logo must be 1 MB or smaller.", 413)

    declared = (upload.mimetype or "").strip().lower()
    expected = MIME_TO_FORMAT.get(declared)
    detected = detect_format(data)

    if MODE == "secure":
        if expected is None:
            return api_error("Unsupported file type. Use PNG, JPEG, or SVG.", 415)
        if detected != expected:
            return api_error("The file contents do not match the declared image type.", 415)
        selected_format = expected
    else:
        # Vulnerable mode trusts the declared SVG type and also accepts an
        # XML/SVG payload that arrives with a different image content type.
        if declared == "image/svg+xml" or detected == "svg":
            selected_format = "svg"
        elif detected in {"png", "jpeg"}:
            selected_format = detected
        elif expected in {"png", "jpeg"}:
            selected_format = expected
        else:
            return api_error("Unsupported file type. Use PNG, JPEG, or SVG.", 415)

    original_name = secure_filename(upload.filename)[:80] or "logo"
    timestamp = datetime.now().strftime("%b %d, %Y at %H:%M")

    if selected_format == "svg":
        try:
            if MODE == "secure":
                info = parse_svg_secure(data)
            else:
                info = parse_svg_vulnerable(data)
        except UnsafeXMLError as error:
            return api_error(str(error), 400)
        except Exception as error:  # noqa: BLE001 - convert parser errors to product errors
            app.logger.info("SVG metadata extraction failed: %s", error)
            return api_error(
                "We could not read this SVG. Please upload a valid vector logo.",
                400,
            )

        stored = data
        extension = "svg"
    else:
        try:
            info = process_raster(data)
        except Exception as error:  # noqa: BLE001 - Pillow exposes many error types
            app.logger.info("Raster image validation failed: %s", error)
            return api_error(
                "We could not read this image. Please upload a PNG, JPEG, or SVG.",
                400,
            )

        stored = info.pop("stored")
        extension = info.pop("extension")

    filename = f"{secrets.token_hex(8)}.{extension}"
    try:
        (UPLOAD_DIR / filename).write_bytes(stored)
    except OSError as error:
        app.logger.error("Could not store uploaded logo: %s", error)
        return api_error("The logo could not be stored. Please try again.", 500)

    logo_url = url_for("uploaded_file", filename=filename)
    update_workspace(
        logo_url=logo_url,
        title=info["title"],
        width=info["width"],
        height=info["height"],
        logo_format=info["format"],
        filename=original_name,
    )

    return jsonify(
        {
            "ok": True,
            "logo_url": logo_url,
            "filename": filename,
            "width": info["width"],
            "height": info["height"],
            "title": info["title"],
            "format": info["format"],
            "original_name": original_name,
            "message": "Workspace logo updated.",
            "updated_at": timestamp,
        }
    )


@app.get("/uploads/<filename>")
def uploaded_file(filename):
    if not re.fullmatch(r"[0-9a-f]{16}\.(svg|png)", filename):
        abort(404)

    mimetype = "image/svg+xml" if filename.endswith(".svg") else "image/png"
    response = send_from_directory(
        str(UPLOAD_DIR),
        filename,
        mimetype=mimetype,
        max_age=0,
    )
    response.headers["Content-Disposition"] = f'inline; filename="{filename}"'
    response.headers["Content-Security-Policy"] = (
        "sandbox; default-src 'none'; style-src 'unsafe-inline'"
    )
    response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    response.headers["Cache-Control"] = "no-store"
    return response


# ---------------------------------------------------------------------------
# Headers and error handlers
# ---------------------------------------------------------------------------


@app.after_request
def add_lab_headers(response):
    response.headers["X-Lab-Mode"] = MODE_LABEL
    response.headers["X-Product"] = "Meridian"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"

    if request.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"

    if MODE == "secure" and response.mimetype == "text/html":
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; img-src 'self' data:; "
            "style-src 'self' 'unsafe-inline'; script-src 'self'; "
            "base-uri 'none'; form-action 'self'",
        )

    return response


@app.errorhandler(413)
def upload_too_large(_error):
    if request.path.startswith("/api/"):
        return api_error("The logo must be 1 MB or smaller.", 413)
    return "The upload is too large.", 413


@app.errorhandler(404)
def not_found(_error):
    if request.path.startswith("/api/"):
        return api_error("Not found.", 404)
    return "Not found.", 404


if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=int(os.environ.get("APP_PORT", "5000")),
        debug=False,
    )
