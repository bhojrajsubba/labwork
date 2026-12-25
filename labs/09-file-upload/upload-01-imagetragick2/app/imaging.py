"""ImageMagick boundary for Frameflow.

Every upload is handed to the system ``convert`` binary with the active
ImageMagick policy.xml untouched by application code. That is the whole lab:
the application trusts the image processor's defaults.
"""

from __future__ import annotations

import hashlib
import os
import subprocess
import time

from config import (
    CONVERT_TIMEOUT_SECONDS,
    POLICY_PATH,
    PREVIEW_MAX_GEOMETRY,
)
from lab_logging import log

ERROR_SUMMARY_LIMIT = 700


def _short_error(stderr: str, fallback: str) -> str:
    text = (stderr or "").strip() or fallback
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    # Prefer the final descriptive lines; ImageMagick repeats its first line.
    summary = " | ".join(lines[-3:]) if lines else text
    if len(summary) > ERROR_SUMMARY_LIMIT:
        summary = summary[: ERROR_SUMMARY_LIMIT - 1] + "…"
    return summary


def convert_to_preview(input_path: str, preview_path: str) -> dict:
    """Run ImageMagick convert on an uploaded file and return a result dict."""
    command = [
        "convert",
        input_path,
        "-auto-orient",
        "-strip",
        "-resize",
        PREVIEW_MAX_GEOMETRY,
        "-background",
        "white",
        "-alpha",
        "remove",
        "-alpha",
        "off",
        f"png:{preview_path}",
    ]
    log(
        "imaging.convert_start",
        input_path=input_path,
        output_path=preview_path,
        command=command,
    )

    started = time.perf_counter()
    stdout = ""
    stderr = ""
    returncode = None
    timed_out = False
    exception = None

    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            timeout=CONVERT_TIMEOUT_SECONDS,
            check=False,
        )
        returncode = completed.returncode
        stdout = completed.stdout.decode("utf-8", errors="replace")
        stderr = completed.stderr.decode("utf-8", errors="replace")
    except subprocess.TimeoutExpired as error:
        timed_out = True
        stdout = (error.stdout or b"").decode("utf-8", errors="replace") if isinstance(error.stdout, (bytes, bytearray)) else (error.stdout or "")
        stderr = (error.stderr or b"").decode("utf-8", errors="replace") if isinstance(error.stderr, (bytes, bytearray)) else (error.stderr or "")
    except OSError as error:
        exception = repr(error)

    duration_ms = round((time.perf_counter() - started) * 1000, 2)

    preview_exists = os.path.isfile(preview_path) and os.path.getsize(preview_path) > 0
    if timed_out:
        status = "failed"
        error_summary = f"ImageMagick timed out after {CONVERT_TIMEOUT_SECONDS}s"
    elif exception is not None:
        status = "failed"
        error_summary = f"Could not execute ImageMagick: {exception}"
    elif returncode == 0 and preview_exists:
        status = "ready"
        error_summary = ""
    else:
        status = "failed"
        error_summary = _short_error(stderr, f"ImageMagick exited with status {returncode}")
        if returncode == 0 and not preview_exists:
            error_summary = "ImageMagick reported success but produced no preview"

    if status != "ready":
        try:
            os.unlink(preview_path)
        except FileNotFoundError:
            pass
        except OSError:
            pass

    log(
        "imaging.convert_finish",
        input_path=input_path,
        output_path=preview_path,
        command=command,
        returncode=returncode,
        timed_out=timed_out,
        exception=exception,
        duration_ms=duration_ms,
        status=status,
        preview_exists=preview_exists,
        stdout=stdout,
        stderr=stderr,
        error=error_summary,
    )

    return {
        "status": status,
        "error": error_summary,
        "returncode": returncode,
        "timed_out": timed_out,
        "duration_ms": duration_ms,
        "stdout": stdout,
        "stderr": stderr,
        "preview_exists": preview_exists,
    }


def _run_version(command: list[str]) -> str:
    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return "unavailable"
    output = (completed.stdout or completed.stderr or b"").decode("utf-8", errors="replace")
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    return lines[0] if lines else "unknown"


_version_cache: dict | None = None


def tool_versions() -> dict:
    global _version_cache
    if _version_cache is None:
        _version_cache = {
            "imagemagick": _run_version(["convert", "-version"]),
            "ghostscript": _run_version(["gs", "--version"]),
        }
    return dict(_version_cache)


def policy_sha256() -> str | None:
    try:
        with open(POLICY_PATH, "rb") as handle:
            return hashlib.sha256(handle.read()).hexdigest()
    except OSError:
        return None
