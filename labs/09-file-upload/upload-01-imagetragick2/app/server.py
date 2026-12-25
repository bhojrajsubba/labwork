"""Frameflow upload-and-preview app for the ImageTragick2 lab.

Members sign in, upload an image, and ImageMagick's ``convert`` writes a PNG
preview. In MODE=vulnerable the container runs stock Ubuntu 22.04 ImageMagick
6.9.11-60 + Ghostscript 9.55.0 with Ubuntu's default policy.xml. In
MODE=secure the entrypoint swaps in a strict allowlist policy.xml.

Routes:
  GET  /                       public landing page
  GET  /login, POST /login     HTML sign-in
  POST /api/login              JSON sign-in
  POST /logout                 end the file-backed session
  GET  /studio                 member upload dashboard
  POST /upload                 HTML multipart upload
  GET  /api/uploads            JSON list of the member's uploads
  POST /api/uploads            JSON multipart upload (field: image)
  GET  /previews/<id>.png      protected preview image
  GET  /admin                  admin console (role must be "admin")
  GET  /healthz                container health / runtime metadata
"""

from __future__ import annotations

import hmac
import logging
import os
import secrets
from datetime import timedelta

import logging_setup  # noqa: F401  (configure JSON logging before Flask)

from flask import (
    Flask,
    Response,
    abort,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.exceptions import HTTPException

from config import (
    ALLOWED_EXTENSIONS,
    APP_NAME,
    APP_TAGLINE,
    DEMO_USER,
    FLAG_ADMIN,
    MAX_CONTENT_LENGTH,
    MODE,
    PRODUCT_SLUG,
    SESSION_COOKIE_HTTPONLY,
    SESSION_COOKIE_NAME,
    SESSION_COOKIE_SAMESITE,
    SESSION_COOKIE_SECURE,
    SESSION_DIR,
    SESSION_MAX_AGE_HOURS,
    UPLOAD_ROOT,
    WORKSPACE_NAME,
    get_user,
    public_user,
)
from imaging import convert_to_preview, policy_sha256, tool_versions
from lab_logging import init_request_logging, log
from sessions import FileSessionInterface
from uploads import (
    UploadValidationError,
    get_record,
    init_storage,
    preview_path_for,
    public_record,
    records_count,
    records_for_user,
    save_record,
    save_uploaded_file,
    utc_now_iso,
)

logger = logging.getLogger("lab")

UPLOAD_ERROR_MESSAGES = {
    "missing_file": "Choose an image file before uploading.",
    "missing_name": "Choose an image file before uploading.",
    "invalid_name": "That filename is not supported.",
    "extension": "That file type is not accepted. Use JPG, PNG, GIF, or WebP.",
    "too_large": "That file is larger than the 8 MB upload limit.",
    "server": "The upload could not be processed. Check the server log for details.",
}


def _current_user() -> dict | None:
    email = session.get("username")
    if not email:
        return None
    user = get_user(email)
    if user:
        return user
    # A session file may name an unknown user; still keep the session usable
    # for display and authorization decisions (which is the point of Ex 3).
    local = str(email).split("@", 1)[0] or "member"
    return {
        "email": email,
        "password": None,
        "name": session.get("name") or local.replace(".", " ").title(),
        "title": "Studio Member",
        "role": session.get("role", "member"),
        "handle": local,
        "initials": local[:2].upper(),
        "color": "#5f6b63",
    }


def _authenticate(email: str | None, password: str | None) -> dict | None:
    user = get_user(email)
    if not user or not user.get("password"):
        return None
    supplied = password or ""
    if not hmac.compare_digest(user["password"], supplied):
        return None
    return user


def _start_session(user: dict) -> None:
    session.clear()
    session["username"] = user["email"]
    session["role"] = user["role"]
    session["name"] = user["name"]
    session["login_at"] = utc_now_iso()
    session.modified = True


def _wants_json() -> bool:
    return request.path.startswith("/api/") or request.is_json


def _login_required(view):
    from functools import wraps

    @wraps(view)
    def wrapped(*args, **kwargs):
        if not _current_user():
            if _wants_json():
                return jsonify({"ok": False, "error": "Authentication required"}), 401
            return redirect(url_for("login", next=request.path))
        return view(*args, **kwargs)

    return wrapped


def _render_error(code: int, title: str, message: str):
    return (
        render_template(
            "error.html",
            code=code,
            title=title,
            message=message,
        ),
        code,
    )


def create_app() -> Flask:
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=os.environ.get("SECRET_KEY", "frameflow-lab-secret"),
        MAX_CONTENT_LENGTH=MAX_CONTENT_LENGTH,
        SESSION_COOKIE_NAME=SESSION_COOKIE_NAME,
        SESSION_COOKIE_HTTPONLY=SESSION_COOKIE_HTTPONLY,
        SESSION_COOKIE_SAMESITE=SESSION_COOKIE_SAMESITE,
        SESSION_COOKIE_SECURE=SESSION_COOKIE_SECURE,
        PERMANENT_SESSION_LIFETIME=timedelta(hours=SESSION_MAX_AGE_HOURS),
    )

    init_storage()
    app.session_interface = FileSessionInterface(SESSION_DIR)
    init_request_logging(app, PRODUCT_SLUG, MODE)

    @app.context_processor
    def inject_template_context():
        user = _current_user()
        return {
            "app_name": APP_NAME,
            "app_tagline": APP_TAGLINE,
            "workspace_name": WORKSPACE_NAME,
            "mode": MODE,
            "current_user": user,
            "current_role": session.get("role"),
            "is_admin": session.get("role") == "admin",
            "allowed_extensions": ALLOWED_EXTENSIONS,
            "max_upload_mb": MAX_CONTENT_LENGTH // (1024 * 1024),
        }

    @app.get("/healthz")
    def healthz():
        versions = tool_versions()
        return jsonify(
            {
                "ok": True,
                "status": "ok",
                "service": "upload01-app",
                "product": APP_NAME,
                "workspace": WORKSPACE_NAME,
                "mode": MODE,
                "imagemagick": versions["imagemagick"],
                "ghostscript": versions["ghostscript"],
                "policy_sha256": policy_sha256(),
                "upload_root": UPLOAD_ROOT,
                "session_dir": SESSION_DIR,
            }
        )

    @app.get("/")
    def landing():
        return render_template(
            "landing.html",
            member_count=2,
        )

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "GET":
            if _current_user():
                return redirect(url_for("studio"))
            return render_template(
                "login.html",
                error=None,
                email="",
                next_url=request.args.get("next", ""),
                demo_email=DEMO_USER["email"],
                demo_password=DEMO_USER["password"],
            )

        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")
        user = _authenticate(email, password)
        if not user:
            log("auth.login_failed", email=email, reason="invalid_credentials")
            return (
                render_template(
                    "login.html",
                    error="That email and password combination did not match a studio account.",
                    email=email,
                    next_url=request.form.get("next", ""),
                    demo_email=DEMO_USER["email"],
                    demo_password=DEMO_USER["password"],
                ),
                401,
            )

        _start_session(user)
        log("auth.login_success", user=user["email"], role=user["role"])
        next_url = (request.args.get("next") or request.form.get("next") or "").strip()
        if not next_url.startswith("/") or next_url.startswith("//"):
            next_url = url_for("studio")
        return redirect(next_url)

    @app.post("/api/login")
    def api_login():
        if request.is_json:
            payload = request.get_json(silent=True) or {}
        else:
            payload = request.form
        email = str(payload.get("email", "")).strip()
        password = str(payload.get("password", ""))
        user = _authenticate(email, password)
        if not user:
            log("auth.login_failed", email=email, reason="invalid_credentials")
            return jsonify({"ok": False, "error": "Invalid email or password"}), 401

        _start_session(user)
        log("auth.login_success", user=user["email"], role=user["role"])
        return jsonify(
            {
                "ok": True,
                "user": public_user(user),
                "session_cookie": SESSION_COOKIE_NAME,
            }
        )

    @app.post("/logout")
    def logout():
        email = session.get("username")
        session.clear()
        session.modified = True
        if email:
            log("auth.logout", user=email)
        return redirect(url_for("landing"))

    @app.get("/studio")
    @_login_required
    def studio():
        user = _current_user()
        uploads = [public_record(record) for record in records_for_user(user["email"])]
        uploaded_id = request.args.get("uploaded", "").strip()
        uploaded_record = next(
            (item for item in uploads if item["id"] == uploaded_id), None
        )
        error_code = request.args.get("error", "").strip()
        error_message = UPLOAD_ERROR_MESSAGES.get(error_code)
        return render_template(
            "studio.html",
            uploads=uploads,
            uploaded_id=uploaded_id,
            uploaded_record=uploaded_record,
            error_message=error_message,
        )

    def _handle_upload(user: dict, file_storage) -> dict:
        saved = save_uploaded_file(user, file_storage)
        upload_id = secrets.token_hex(8)
        preview_path = preview_path_for(upload_id)
        record = {
            "id": upload_id,
            "username": user["email"],
            "owner_name": user["name"],
            "filename": saved["safe_filename"],
            "original_filename": saved["original_filename"],
            "stored_path": saved["stored_path"],
            "preview_path": preview_path,
            "size": saved["size"],
            "created_at": utc_now_iso(),
            "status": "processing",
            "error": "",
        }
        log(
            "upload.accepted",
            upload_id=upload_id,
            user=user["email"],
            filename=saved["safe_filename"],
            original_filename=saved["original_filename"],
            stored_path=saved["stored_path"],
            size=saved["size"],
            extension=saved["extension"],
        )

        result = convert_to_preview(saved["stored_path"], preview_path)
        record.update(
            {
                "status": result["status"],
                "error": result["error"],
                "returncode": result["returncode"],
                "duration_ms": result["duration_ms"],
            }
        )
        save_record(record)
        log(
            "upload.processed",
            upload_id=upload_id,
            user=user["email"],
            filename=saved["safe_filename"],
            stored_path=saved["stored_path"],
            status=record["status"],
            returncode=record["returncode"],
            duration_ms=record["duration_ms"],
            preview_path=preview_path if record["status"] == "ready" else None,
            error=record["error"] or None,
        )
        return record

    @app.post("/upload")
    @_login_required
    def upload_form():
        file_storage = request.files.get("image")
        if not file_storage or not file_storage.filename:
            return redirect(url_for("studio", error="missing_file"))
        user = _current_user()
        try:
            record = _handle_upload(user, file_storage)
        except UploadValidationError as error:
            log(
                "upload.rejected",
                user=user["email"],
                filename=file_storage.filename,
                reason=error.code,
                message=str(error),
            )
            code = "extension" if error.code in {"extension", "invalid_name"} else "missing_file"
            return redirect(url_for("studio", error=code))
        except Exception as error:  # pragma: no cover - defensive route guard
            log(
                "upload.failed",
                level=logging.ERROR,
                user=user["email"],
                filename=file_storage.filename,
                error=repr(error),
            )
            logger.exception("upload.failed")
            return redirect(url_for("studio", error="server"))
        return redirect(url_for("studio", uploaded=record["id"]))

    @app.get("/api/uploads")
    @_login_required
    def api_uploads():
        user = _current_user()
        uploads = [public_record(record) for record in records_for_user(user["email"])]
        return jsonify({"ok": True, "uploads": uploads})

    @app.post("/api/uploads")
    @_login_required
    def api_upload():
        file_storage = request.files.get("image") or request.files.get("file")
        if not file_storage or not file_storage.filename:
            return jsonify({"ok": False, "error": "Multipart field 'image' is required"}), 400
        user = _current_user()
        try:
            record = _handle_upload(user, file_storage)
        except UploadValidationError as error:
            log(
                "upload.rejected",
                user=user["email"],
                filename=file_storage.filename,
                reason=error.code,
                message=str(error),
            )
            return jsonify({"ok": False, "error": str(error), "code": error.code}), 400
        except Exception as error:  # pragma: no cover - defensive route guard
            log(
                "upload.failed",
                level=logging.ERROR,
                user=user["email"],
                filename=file_storage.filename,
                error=repr(error),
            )
            logger.exception("upload.failed")
            return jsonify({"ok": False, "error": "Upload failed"}), 500
        return jsonify({"ok": True, "upload": public_record(record)}), 201

    @app.get("/previews/<upload_id>.png")
    @_login_required
    def preview(upload_id: str):
        record = get_record(upload_id)
        if not record:
            abort(404)
        user = _current_user()
        if record.get("username") != user["email"] and session.get("role") != "admin":
            log(
                "preview.denied",
                upload_id=upload_id,
                user=session.get("username"),
                owner=record.get("username"),
            )
            return _render_error(
                403,
                "Preview access denied",
                "This preview belongs to a different studio member.",
            )
        if record.get("status") != "ready":
            abort(404)
        path = preview_path_for(upload_id)
        if not os.path.isfile(path):
            abort(404)
        log("preview.served", upload_id=upload_id, user=session.get("username"), path=path)
        # Shared request logging reads response.get_data() after the request;
        # return bytes instead of a direct-passthrough file wrapper so PNG
        # previews can be logged and served together.
        with open(path, "rb") as handle:
            data = handle.read()
        response = Response(data, mimetype="image/png")
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/admin")
    @_login_required
    def admin():
        role = session.get("role")
        if role != "admin":
            log(
                "admin.access_denied",
                user=session.get("username"),
                role=role,
                required_role="admin",
            )
            return _render_error(
                403,
                "Admin access required",
                "The studio control room is limited to administrator sessions.",
            )
        log(
            "admin.access_granted",
            user=session.get("username"),
            role=role,
            session=dict(session),
        )
        return render_template(
            "admin.html",
            flag=FLAG_ADMIN,
            upload_count=records_count(),
            session_data=dict(session),
        )

    @app.errorhandler(413)
    def upload_too_large(_error):
        if _wants_json():
            return (
                jsonify(
                    {
                        "ok": False,
                        "error": f"Upload exceeds the {MAX_CONTENT_LENGTH // (1024 * 1024)} MB limit",
                    }
                ),
                413,
            )
        return redirect(url_for("studio", error="too_large"))

    @app.errorhandler(404)
    def not_found(_error):
        if _wants_json():
            return jsonify({"ok": False, "error": "Not found"}), 404
        return _render_error(
            404,
            "Page not found",
            "The frame you were looking for is not in this studio.",
        )

    @app.errorhandler(500)
    def server_error(_error):
        if _wants_json():
            return jsonify({"ok": False, "error": "Internal server error"}), 500
        return _render_error(
            500,
            "Something went wrong",
            "The studio hit an unexpected error. Check the server logs.",
        )

    return app


app = create_app()


if __name__ == "__main__":  # pragma: no cover
    app.run(host="127.0.0.1", port=5000, debug=False)
