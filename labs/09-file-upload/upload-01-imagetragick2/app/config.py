"""Frameflow configuration for the ImageTragick2 upload lab.

Frameflow is a small creative-review workspace: members upload stills and the
server runs ImageMagick's ``convert`` to produce a normalized PNG preview.

MODE=vulnerable keeps the stock Ubuntu 22.04 ImageMagick policy (plus
Ghostscript 9.55.0) and is intentionally exploitable.
MODE=secure applies the strict allowlist policy in policies/policy-secure.xml.
"""

from __future__ import annotations

import os
from datetime import timedelta

APP_NAME = "Frameflow"
APP_TAGLINE = "Every frame, quietly polished."
PRODUCT_SLUG = "frameflow"
WORKSPACE_NAME = "Frameflow Studio"
WORKSPACE_DOMAIN = "frameflow.test"

MODE = os.environ.get("MODE", "vulnerable").strip().lower()
if MODE not in {"vulnerable", "secure"}:
    MODE = "vulnerable"

# Lab flags. FLAG_READ lives only in PRIVATE_TOKEN_PATH inside the image and is
# never rendered by application code; it can only be reached through the
# ImageMagick coder stack. FLAG_ADMIN is only shown by /admin to a session
# whose server-side file says role=admin.
FLAG_READ = "FLAG{1m4g3m4g1ck_svg_text_r34d}"
FLAG_ADMIN = "FLAG{1m4g3m4g1ck_tmp_s3ss10n_pwn}"
PRIVATE_TOKEN_PATH = "/srv/frameflow/private/launch-token.txt"

# Runtime storage lives under /tmp so the compose tmpfs bounds it and every
# restart starts from a clean slate. Sessions share /tmp with Ghostscript.
UPLOAD_ROOT = "/tmp/frameflow_uploads"
PREVIEW_ROOT = "/tmp/frameflow_previews"
SESSION_DIR = "/tmp/frameflow_sessions"
STATE_DIR = "/tmp/frameflow_state"
STATE_FILE = os.path.join(STATE_DIR, "uploads.json")
POLICY_PATH = "/etc/ImageMagick-6/policy.xml"

SESSION_COOKIE_NAME = "frameflow_sid"
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
SESSION_COOKIE_SECURE = False
SESSION_MAX_AGE_HOURS = 12

ALLOWED_EXTENSIONS = (".jpg", ".jpeg", ".png", ".gif", ".webp")
MAX_CONTENT_LENGTH = 8 * 1024 * 1024
PREVIEW_MAX_GEOMETRY = "1400x1400>"
CONVERT_TIMEOUT_SECONDS = 30

# Simulated studio team. The admin account is intentionally non-loginable:
# the /admin console trusts the role stored in the server-side session file.
USERS = [
    {
        "email": "maya.chen@frameflow.test",
        "password": "gallery123",
        "name": "Maya Chen",
        "title": "Staff Photographer",
        "role": "member",
        "handle": "maya.chen",
        "initials": "MC",
        "color": "#d65a36",
    },
    {
        "email": "elena.rossi@frameflow.test",
        "password": None,
        "name": "Elena Rossi",
        "title": "Studio Director",
        "role": "admin",
        "handle": "elena.rossi",
        "initials": "ER",
        "color": "#24655b",
    },
]

USERS_BY_EMAIL = {user["email"]: user for user in USERS}
DEMO_USER = USERS[0]


def get_user(email: str | None) -> dict | None:
    if not email:
        return None
    return USERS_BY_EMAIL.get(email.strip().lower())


def public_user(user: dict) -> dict:
    """Return the non-secret fields of a seeded user record."""
    return {
        "email": user["email"],
        "name": user["name"],
        "title": user["title"],
        "role": user["role"],
        "handle": user["handle"],
        "initials": user["initials"],
        "color": user["color"],
    }


def session_lifetime() -> timedelta:
    return timedelta(hours=SESSION_MAX_AGE_HOURS)
