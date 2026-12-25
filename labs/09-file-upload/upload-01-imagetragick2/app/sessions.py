"""Server-side, file-backed Flask sessions for Frameflow.

Only a random session id is stored in the browser cookie. The session payload
(username, role, name, login time) lives in a JSON file:

    /tmp/frameflow_sessions/sess_<sid>

This mirrors the classic PHP file-session layout (``/tmp/sess_<id>``) that
turns an arbitrary write in /tmp into privilege escalation.
"""

from __future__ import annotations

import json
import os
import re
import secrets
from datetime import timedelta

from flask import request
from flask.sessions import SecureCookieSession, SessionInterface

from config import (
    SESSION_COOKIE_HTTPONLY,
    SESSION_COOKIE_SAMESITE,
    SESSION_COOKIE_SECURE,
    SESSION_MAX_AGE_HOURS,
)

SID_RE = re.compile(r"^[0-9a-f]{32}$")


class FileSessionInterface(SessionInterface):
    def __init__(self, directory: str):
        self.directory = directory
        os.makedirs(self.directory, exist_ok=True)

    def _cookie_name(self, app) -> str:
        return app.config.get("SESSION_COOKIE_NAME", "frameflow_sid")

    def _session_path(self, sid: str) -> str:
        return os.path.join(self.directory, f"sess_{sid}")

    def open_session(self, app, request):
        sid = request.cookies.get(self._cookie_name(app))
        if not sid or not SID_RE.fullmatch(sid):
            return SecureCookieSession()
        try:
            with open(self._session_path(sid), "r", encoding="utf-8") as handle:
                data = json.load(handle)
        except (FileNotFoundError, OSError, ValueError, TypeError):
            return SecureCookieSession()
        if not isinstance(data, dict):
            return SecureCookieSession()
        session = SecureCookieSession()
        session.update(data)
        session.modified = False
        session.accessed = True
        return session

    def save_session(self, app, session, response):
        if not session.accessed:
            return

        name = self._cookie_name(app)
        cookie_sid = request.cookies.get(name)
        valid_cookie_sid = cookie_sid if cookie_sid and SID_RE.fullmatch(cookie_sid) else None
        cookie_path = self.get_cookie_path(app)
        cookie_domain = self.get_cookie_domain(app)

        if not session:
            if valid_cookie_sid:
                try:
                    os.unlink(self._session_path(valid_cookie_sid))
                except FileNotFoundError:
                    pass
                except OSError:
                    pass
            if cookie_sid:
                response.delete_cookie(
                    name,
                    path=cookie_path,
                    domain=cookie_domain,
                    samesite=SESSION_COOKIE_SAMESITE,
                )
            return

        # An untouched session loaded from disk does not need to be rewritten.
        # In particular this preserves a forged session file as-is on GETs.
        if not session.modified and valid_cookie_sid:
            return

        sid = valid_cookie_sid or secrets.token_hex(16)
        path = self._session_path(sid)
        temporary = f"{path}.{secrets.token_hex(4)}.tmp"
        payload = dict(session)
        with open(temporary, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, ensure_ascii=True, separators=(",", ":"))
        os.chmod(temporary, 0o600)
        os.replace(temporary, path)

        max_age = int(timedelta(hours=SESSION_MAX_AGE_HOURS).total_seconds())
        response.set_cookie(
            name,
            sid,
            max_age=max_age,
            httponly=SESSION_COOKIE_HTTPONLY,
            samesite=SESSION_COOKIE_SAMESITE,
            secure=SESSION_COOKIE_SECURE,
            path=cookie_path,
            domain=cookie_domain,
        )
