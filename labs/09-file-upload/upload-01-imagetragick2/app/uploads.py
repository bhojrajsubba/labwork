"""Upload bookkeeping and preview metadata for Frameflow.

Uploads are intentionally stored on the filesystem under a predictable path:

    /tmp/frameflow_uploads/<handle>/<original-filename>

ImageMagick processes the stored original in place and writes a PNG preview to
/tmp/frameflow_previews/<upload-id>.png. Metadata is kept in a small JSON file
so the single-container lab needs no database.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import threading
from datetime import datetime, timezone

from werkzeug.utils import secure_filename

from config import (
    ALLOWED_EXTENSIONS,
    PREVIEW_ROOT,
    STATE_FILE,
    UPLOAD_ROOT,
)

UPLOAD_ID_RE = re.compile(r"^[0-9a-f]{16}$")
MAX_STORED_RECORDS = 200

_state_lock = threading.RLock()


class UploadValidationError(Exception):
    def __init__(self, message: str, code: str):
        super().__init__(message)
        self.code = code


def utc_now_iso() -> str:
    return (
        datetime.now(timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )


def init_storage() -> None:
    for directory in (UPLOAD_ROOT, PREVIEW_ROOT, os.path.dirname(STATE_FILE)):
        os.makedirs(directory, exist_ok=True)


def _load_records() -> list[dict]:
    try:
        with open(STATE_FILE, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (FileNotFoundError, OSError, ValueError, TypeError):
        return []
    if not isinstance(data, list):
        return []
    return [item for item in data if isinstance(item, dict)]


def _write_records(records: list[dict]) -> None:
    os.makedirs(os.path.dirname(STATE_FILE), exist_ok=True)
    temporary = f"{STATE_FILE}.{secrets.token_hex(4)}.tmp"
    with open(temporary, "w", encoding="utf-8") as handle:
        json.dump(records[:MAX_STORED_RECORDS], handle, ensure_ascii=True, indent=2)
    os.replace(temporary, STATE_FILE)


def save_record(record: dict) -> None:
    with _state_lock:
        records = [r for r in _load_records() if r.get("id") != record.get("id")]
        records.insert(0, record)
        _write_records(records)


def get_record(upload_id: str) -> dict | None:
    if not upload_id or not UPLOAD_ID_RE.fullmatch(upload_id):
        return None
    with _state_lock:
        for record in _load_records():
            if record.get("id") == upload_id:
                return record
    return None


def records_for_user(email: str | None) -> list[dict]:
    with _state_lock:
        records = _load_records()
    if email:
        records = [r for r in records if r.get("username") == email]
    return records


def records_count() -> int:
    with _state_lock:
        return len(_load_records())


def upload_directory(handle: str) -> str:
    safe_handle = secure_filename(handle) or "member"
    directory = os.path.join(UPLOAD_ROOT, safe_handle)
    os.makedirs(directory, exist_ok=True)
    try:
        os.chmod(directory, 0o700)
    except OSError:
        pass
    return directory


def save_uploaded_file(user: dict, file_storage) -> dict:
    raw_name = (file_storage.filename or "").replace("\\", "/")
    original_name = raw_name.rsplit("/", 1)[-1].strip()
    if not original_name:
        raise UploadValidationError("Choose an image file to upload.", "missing_name")

    safe_name = secure_filename(original_name)
    if not safe_name:
        raise UploadValidationError("That filename is not supported.", "invalid_name")

    extension = os.path.splitext(safe_name)[1].lower()
    if extension not in ALLOWED_EXTENSIONS:
        allowed = ", ".join(ext.lstrip(".").upper() for ext in ALLOWED_EXTENSIONS)
        raise UploadValidationError(
            f"Unsupported file extension '{extension or '(none)'}'. Accepted formats: {allowed}.",
            "extension",
        )

    directory = upload_directory(user["handle"])
    stored_path = os.path.join(directory, safe_name)
    file_storage.save(stored_path)
    try:
        os.chmod(stored_path, 0o600)
    except OSError:
        pass

    return {
        "original_filename": original_name,
        "safe_filename": safe_name,
        "extension": extension,
        "stored_path": stored_path,
        "size": os.path.getsize(stored_path),
    }


def preview_path_for(upload_id: str) -> str:
    return os.path.join(PREVIEW_ROOT, f"{upload_id}.png")


def public_record(record: dict) -> dict:
    """Return the JSON-safe upload view used by the UI and API."""
    preview_url = None
    if record.get("status") == "ready":
        preview_url = f"/previews/{record['id']}.png"
    return {
        "id": record.get("id"),
        "filename": record.get("filename"),
        "stored_path": record.get("stored_path"),
        "size": record.get("size"),
        "status": record.get("status"),
        "error": record.get("error") or None,
        "preview_url": preview_url,
        "created_at": record.get("created_at"),
        "duration_ms": record.get("duration_ms"),
        "owner": record.get("owner_name"),
    }
