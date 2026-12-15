#!/usr/bin/env python3
"""HireFlow resume screening service for the blind OOB XXE lab.

The product accepts DOCX resumes, extracts text in a background worker, and
stores only screening metadata. The UI never displays resume text, which is
what makes this lab a blind XXE exercise.

The only difference between the lab modes is the DOCX XML parser:

* vulnerable mode resolves entities and can fetch remote DTDs
* secure mode rejects DTDs and entities before parsing

The uploaded document remains a normal product feature in both modes.
"""

import os
import queue
import re
import secrets
import threading
import time
import zipfile
from datetime import datetime
from functools import wraps
from pathlib import Path, PurePosixPath
from urllib.parse import urlparse
from urllib.request import ProxyHandler, Request, build_opener

from flask import (
    Flask,
    abort,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from lxml import etree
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

MAX_DOCX_BYTES = config.MAX_DOCX_BYTES
MAX_UPLOAD_REQUEST = MAX_DOCX_BYTES + 2 * 1024 * 1024
MAX_XML_PART_BYTES = config.MAX_XML_PART_BYTES
MAX_ENTITY_BYTES = config.MAX_ENTITY_BYTES
MAX_ZIP_ENTRIES = 256
MAX_XML_PARTS = 64
MAX_UNCOMPRESSED_BYTES = 64 * 1024 * 1024

app = Flask(__name__, static_folder="static", template_folder="templates")
app.config.update(
    SECRET_KEY=os.environ.get("SECRET_KEY", "hireflow_xxe_lab_secret_change_me"),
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

ATTACKER_EMAIL = "maya.chen@hireflow.io"
ATTACKER_PASSWORD = "attacker123"
VICTIM_EMAIL = "devon.ross@hireflow.io"
VICTIM_PASSWORD = "P@sswordVictim2026!"

USERS = {
    ATTACKER_EMAIL: {
        "email": ATTACKER_EMAIL,
        "name": "Maya Chen",
        "role": "Talent Operations Lead",
        "plan": "Growth",
        "company": config.WORKSPACE_NAME,
        "password_hash": generate_password_hash(ATTACKER_PASSWORD),
    },
    VICTIM_EMAIL: {
        "email": VICTIM_EMAIL,
        "name": "Devon Ross",
        "role": "Head of Talent",
        "plan": "Growth",
        "company": config.WORKSPACE_NAME,
        "password_hash": generate_password_hash(VICTIM_PASSWORD),
    },
}

ROLE_OPTIONS = [
    "Senior Product Designer",
    "Backend Engineer",
    "Customer Success Manager",
    "Data Analyst",
    "General application",
]

STATE_LOCK = threading.Lock()

CANDIDATES = {}
CANDIDATE_ORDER = []


def _seed_candidate(
    *,
    candidate_id,
    name,
    role,
    stage,
    status,
    source,
    uploaded_at,
    filename,
    size_label,
    keyword_hits,
    page_count,
    match,
):
    CANDIDATES[candidate_id] = {
        "id": candidate_id,
        "name": name,
        "role": role,
        "stage": stage,
        "status": status,
        "source": source,
        "uploaded_at": uploaded_at,
        "filename": filename,
        "size_label": size_label,
        "keyword_hits": keyword_hits,
        "page_count": page_count,
        "match": match,
        "message": "",
    }
    CANDIDATE_ORDER.append(candidate_id)


_seed_candidate(
    candidate_id="c-avery-walker",
    name="Avery Walker",
    role="Senior Product Designer",
    stage="Applied",
    status="indexed",
    source="Careers page",
    uploaded_at="Today, 09:14",
    filename="avery-walker-resume.docx",
    size_label="184 KB",
    keyword_hits=[
        {"keyword": "Figma", "count": 7},
        {"keyword": "Design systems", "count": 4},
        {"keyword": "B2B SaaS", "count": 3},
    ],
    page_count=2,
    match=92,
)

_seed_candidate(
    candidate_id="c-priya-nair",
    name="Priya Nair",
    role="Backend Engineer",
    stage="Interview",
    status="indexed",
    source="Referral",
    uploaded_at="Yesterday, 16:40",
    filename="priya-nair-resume.docx",
    size_label="211 KB",
    keyword_hits=[
        {"keyword": "Python", "count": 9},
        {"keyword": "AWS", "count": 5},
        {"keyword": "PostgreSQL", "count": 4},
    ],
    page_count=3,
    match=88,
)

_seed_candidate(
    candidate_id="c-marcus-bell",
    name="Marcus Bell",
    role="Customer Success Manager",
    stage="Screening",
    status="indexed",
    source="LinkedIn",
    uploaded_at="Yesterday, 11:08",
    filename="marcus-bell-resume.docx",
    size_label="96 KB",
    keyword_hits=[
        {"keyword": "Salesforce", "count": 6},
        {"keyword": "Onboarding", "count": 4},
        {"keyword": "SaaS", "count": 3},
    ],
    page_count=1,
    match=81,
)

_seed_candidate(
    candidate_id="c-elena-sokolova",
    name="Elena Sokolova",
    role="Data Analyst",
    stage="Offer",
    status="indexed",
    source="Careers page",
    uploaded_at="Dec 12, 14:22",
    filename="elena-sokolova-resume.docx",
    size_label="158 KB",
    keyword_hits=[
        {"keyword": "SQL", "count": 8},
        {"keyword": "dbt", "count": 5},
        {"keyword": "Looker", "count": 3},
    ],
    page_count=2,
    match=95,
)

ROLES = [
    {
        "title": "Senior Product Designer",
        "department": "Design",
        "location": "Remote — US",
        "type": "Full-time",
        "applicants": 48,
        "stage_split": [42, 28, 18, 12],
    },
    {
        "title": "Backend Engineer",
        "department": "Engineering",
        "location": "New York, NY",
        "type": "Full-time",
        "applicants": 73,
        "stage_split": [36, 34, 21, 9],
    },
    {
        "title": "Customer Success Manager",
        "department": "Go-to-market",
        "location": "Austin, TX",
        "type": "Full-time",
        "applicants": 31,
        "stage_split": [51, 26, 15, 8],
    },
    {
        "title": "Data Analyst",
        "department": "Data",
        "location": "Remote — US",
        "type": "Contract",
        "applicants": 26,
        "stage_split": [48, 23, 17, 12],
    },
]

INTERVIEWS = [
    {
        "candidate": "Priya Nair",
        "role": "Backend Engineer",
        "interviewer": "Jonah Reed",
        "time": "Today, 14:00",
        "kind": "Technical screen",
        "status": "Confirmed",
    },
    {
        "candidate": "Elena Sokolova",
        "role": "Data Analyst",
        "interviewer": "Sofia Marin",
        "time": "Tomorrow, 10:30",
        "kind": "Panel",
        "status": "Confirmed",
    },
    {
        "candidate": "Marcus Bell",
        "role": "Customer Success Manager",
        "interviewer": "Maya Chen",
        "time": "Tomorrow, 15:15",
        "kind": "Hiring manager",
        "status": "Awaiting candidate",
    },
]

ACTIVITY = [
    ("Avery Walker", "applied to Senior Product Designer", "18 min ago"),
    ("Priya Nair", "moved to Interview", "1 hr ago"),
    ("You", "shared a scorecard with Jonah Reed", "2 hrs ago"),
    ("Elena Sokolova", "accepted an offer", "Yesterday"),
    ("Marcus Bell", "completed a screening call", "Yesterday"),
]

KEYWORDS = [
    "Python",
    "JavaScript",
    "TypeScript",
    "React",
    "SQL",
    "AWS",
    "Kubernetes",
    "PostgreSQL",
    "Figma",
    "Design systems",
    "B2B SaaS",
    "Salesforce",
    "Onboarding",
    "Looker",
    "dbt",
    "Product",
    "Customer success",
    "Data analysis",
]


# ---------------------------------------------------------------------------
# Candidate helpers
# ---------------------------------------------------------------------------


def candidate_public(candidate):
    """Return the product-safe view of a candidate.

    Uploaded document text is deliberately not part of this object.
    """

    return {
        "id": candidate["id"],
        "name": candidate["name"],
        "role": candidate["role"],
        "stage": candidate["stage"],
        "status": candidate["status"],
        "source": candidate["source"],
        "uploaded_at": candidate["uploaded_at"],
        "filename": candidate["filename"],
        "size_label": candidate["size_label"],
        "keyword_hits": list(candidate.get("keyword_hits", [])),
        "page_count": candidate.get("page_count", 0),
        "match": candidate.get("match", 0),
        "message": candidate.get("message", ""),
    }


def candidates_snapshot():
    with STATE_LOCK:
        return [candidate_public(CANDIDATES[cid]) for cid in CANDIDATE_ORDER]


def candidate_snapshot(candidate_id):
    with STATE_LOCK:
        candidate = CANDIDATES.get(candidate_id)
        return candidate_public(candidate) if candidate else None


def update_candidate(candidate_id, **changes):
    with STATE_LOCK:
        candidate = CANDIDATES.get(candidate_id)
        if candidate is None:
            return None
        candidate.update(changes)
        return candidate_public(candidate)


def display_name_from_filename(filename):
    stem = Path(filename).stem
    stem = re.sub(r"(?i)\b(resume|cv|curriculum|vitae|final|copy|v\d+)\b", " ", stem)
    stem = re.sub(r"[^A-Za-z]+", " ", stem)
    words = [word for word in stem.split() if len(word) > 1][:3]
    if not words:
        return "New candidate"
    return " ".join(word.capitalize() for word in words)


def keyword_hits_from_text(text):
    lowered = text.lower()
    hits = []
    for keyword in KEYWORDS:
        count = lowered.count(keyword.lower())
        if count:
            hits.append({"keyword": keyword, "count": count})
    hits.sort(key=lambda item: (-item["count"], item["keyword"]))
    return hits[:5]


def estimate_pages(text):
    words = len(text.split())
    return max(1, min(24, round(words / 450) or 1))


def estimate_match(hits):
    if not hits:
        return 64
    return min(98, 68 + len(hits) * 6)


# ---------------------------------------------------------------------------
# DOCX archive validation
# ---------------------------------------------------------------------------


class UnsafeDocumentError(ValueError):
    """Raised when a DOCX archive or XML part is not safe to process."""


def _safe_zip_name(name):
    if not name or "\x00" in name:
        return False
    if name.startswith(("/", "\\")) or "\\" in name:
        return False
    if re.match(r"^[A-Za-z]:", name):
        return False
    parts = PurePosixPath(name).parts
    if any(part in ("", "..") for part in parts):
        return False
    return True


def _is_xml_part(name):
    lower = name.lower()
    return lower.endswith(".xml") and (
        lower.startswith("word/")
        or lower.startswith("docprops/")
        or lower.startswith("customxml/")
    )


def validate_docx_archive(path):
    """Validate ZIP safety and return the XML parts the importer will parse."""

    try:
        archive = zipfile.ZipFile(path)
    except (zipfile.BadZipFile, OSError) as error:
        raise UnsafeDocumentError("The upload is not a valid DOCX archive.") from error

    with archive:
        entries = archive.infolist()
        if not entries or len(entries) > MAX_ZIP_ENTRIES:
            raise UnsafeDocumentError("The DOCX archive has an unexpected number of parts.")

        names = set()
        total_uncompressed = 0

        for info in entries:
            if info.is_dir():
                continue
            if not _safe_zip_name(info.filename):
                raise UnsafeDocumentError("The DOCX archive contains an unsafe path.")
            if info.flag_bits & 0x1:
                raise UnsafeDocumentError("Encrypted DOCX parts are not supported.")
            if info.file_size < 0 or info.file_size > MAX_UNCOMPRESSED_BYTES:
                raise UnsafeDocumentError("The DOCX archive contains an oversized part.")

            total_uncompressed += info.file_size
            if total_uncompressed > MAX_UNCOMPRESSED_BYTES:
                raise UnsafeDocumentError("The DOCX archive expands beyond the allowed size.")

            lower = info.filename.lower()
            if (
                "vbaproject.bin" in lower
                or lower.endswith("vbadata.xml")
                or "/activex/" in lower
            ):
                raise UnsafeDocumentError("Macro-enabled documents are not accepted.")

            if info.compress_size and info.file_size > 1024 * 1024:
                if info.file_size / info.compress_size > 300:
                    raise UnsafeDocumentError("The DOCX archive has an unsafe compression ratio.")

            names.add(info.filename)

        required = {"[Content_Types].xml", "word/document.xml"}
        if not required.issubset(names):
            raise UnsafeDocumentError("The upload is not a Word document.")

        for name in names:
            if not name.endswith(".rels"):
                continue
            try:
                relationships = archive.read(name)
            except (KeyError, OSError, RuntimeError) as error:
                raise UnsafeDocumentError("A DOCX relationship part could not be read.") from error
            if re.search(rb"TargetMode\s*=\s*[\"']External[\"']", relationships, re.IGNORECASE):
                raise UnsafeDocumentError("Documents with external relationships are not accepted.")

        parts = sorted(
            (name for name in names if _is_xml_part(name)),
            key=lambda name: (name != "word/document.xml", name),
        )
        if not parts or len(parts) > MAX_XML_PARTS:
            raise UnsafeDocumentError("The DOCX archive has an unexpected XML layout.")

        for name in parts:
            try:
                if archive.getinfo(name).file_size > MAX_XML_PART_BYTES:
                    raise UnsafeDocumentError("A DOCX XML part is too large.")
            except KeyError as error:
                raise UnsafeDocumentError("A DOCX XML part could not be found.") from error

        return parts


# ---------------------------------------------------------------------------
# XML parsing - the vulnerable and secure implementations
# ---------------------------------------------------------------------------


class RemoteEntityResolver(etree.Resolver):
    """Legacy resolver for remote Word template references.

    The lab image is built against a libxml2 without HTTP support. This small
    resolver keeps the fictional "remote template" compatibility feature
    working. It accepts any http(s) URL, which is exactly the bug: an attacker
    can point it at the cloud metadata service.
    """

    def resolve(self, url, pubid, context):
        if not url.lower().startswith(("http://", "https://")):
            return None

        try:
            request = Request(
                url,
                headers={"User-Agent": config.REMOTE_ENTITY_USER_AGENT},
            )
            opener = build_opener(ProxyHandler({}))
            with opener.open(request, timeout=config.REMOTE_ENTITY_TIMEOUT) as response:
                body = response.read(MAX_ENTITY_BYTES + 1)
            if len(body) > MAX_ENTITY_BYTES:
                app.logger.warning(
                    "Remote entity from %s exceeded the size limit.",
                    urlparse(url).netloc,
                )
                return None
            return self.resolve_string(body, context)
        except Exception as error:  # noqa: BLE001 - parser callbacks must not crash the worker
            app.logger.info(
                "Remote entity fetch failed for %s (%s).",
                urlparse(url).netloc,
                type(error).__name__,
            )
            return None


def parse_xml_vulnerable(data):
    """Parse one DOCX XML part with entity resolution enabled."""

    parser = etree.XMLParser(
        resolve_entities=True,
        no_network=False,
        load_dtd=True,
        huge_tree=False,
        recover=False,
    )
    parser.resolvers.add(RemoteEntityResolver())
    return etree.fromstring(data, parser=parser)


def parse_xml_secure(data):
    """Parse one DOCX XML part with DTDs and entities disabled."""

    import xml.etree.ElementTree as StdET

    from defusedxml import DefusedXmlException
    from defusedxml import ElementTree as DefusedET

    upper = data.upper()
    if b"<!DOCTYPE" in upper or b"<!ENTITY" in upper:
        raise UnsafeDocumentError("DTDs and entity declarations are not allowed.")

    try:
        return DefusedET.fromstring(
            data,
            forbid_dtd=True,
            forbid_entities=True,
            forbid_external=True,
        )
    except (DefusedXmlException, StdET.ParseError, ValueError) as error:
        raise UnsafeDocumentError("The XML part is not safe to parse.") from error


def validate_docx_secure(path, parts):
    """Parse every XML part once with the hardened parser before queueing."""

    with zipfile.ZipFile(path) as archive:
        for name in parts:
            parse_xml_secure(archive.read(name))


def process_docx(path):
    """Extract screening metadata from a DOCX.

    The text itself is used only for keyword counting and is then discarded.
    """

    parts = validate_docx_archive(path)
    document_text = ""

    with zipfile.ZipFile(path) as archive:
        for name in parts:
            data = archive.read(name)
            if MODE == "secure":
                root = parse_xml_secure(data)
            else:
                root = parse_xml_vulnerable(data)
            if name == "word/document.xml":
                document_text = "".join(root.itertext())

    hits = keyword_hits_from_text(document_text)
    return {
        "keyword_hits": hits,
        "page_count": estimate_pages(document_text),
        "match": estimate_match(hits),
    }


# ---------------------------------------------------------------------------
# Background screening worker
# ---------------------------------------------------------------------------

SCREENING_QUEUE = queue.Queue()
WORKER_LOCK = threading.Lock()
WORKER_STARTED = False


def screening_worker():
    while True:
        candidate_id, path = SCREENING_QUEUE.get()
        try:
            update_candidate(candidate_id, status="processing")
            time.sleep(0.55)
            result = process_docx(path)
            update_candidate(
                candidate_id,
                status="indexed",
                keyword_hits=result["keyword_hits"],
                page_count=result["page_count"],
                match=result["match"],
                message="",
            )
        except UnsafeDocumentError as error:
            app.logger.info("DOCX rejected during screening: %s", error)
            update_candidate(
                candidate_id,
                status="failed",
                message="We could not read this document. Try a different DOCX file.",
            )
        except Exception as error:  # noqa: BLE001 - a malformed document must not kill the worker
            app.logger.info("DOCX screening failed: %s", type(error).__name__)
            update_candidate(
                candidate_id,
                status="failed",
                message="We could not read this document. Try a different DOCX file.",
            )
        finally:
            try:
                Path(path).unlink(missing_ok=True)
            except OSError:
                pass
            SCREENING_QUEUE.task_done()


def ensure_worker():
    global WORKER_STARTED
    with WORKER_LOCK:
        if WORKER_STARTED:
            return
        thread = threading.Thread(target=screening_worker, daemon=True)
        thread.start()
        WORKER_STARTED = True


ensure_worker()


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
        return "HF"
    if len(parts) == 1:
        return parts[0][:2].upper()
    return (parts[0][0] + parts[-1][0]).upper()


def first_name(name):
    return (name or "").split()[0]


def status_class(status):
    return {
        "queued": "queued",
        "processing": "processing",
        "indexed": "indexed",
        "failed": "failed",
    }.get(status, "queued")


@app.template_filter("badge_class")
def badge_class(value):
    return re.sub(r"[^a-z0-9]+", "-", (value or "").lower()).strip("-")


@app.context_processor
def inject_globals():
    return {
        "current_user": current_user(),
        "lab_mode": MODE,
        "lab_mode_label": MODE_LABEL,
        "initials": initials,
        "first_name": first_name,
        "status_class": status_class,
        "total_candidates": len(CANDIDATE_ORDER),
        "workspace_name": config.WORKSPACE_NAME,
        "importer_name": config.IMPORTER_NAME,
        "importer_version": config.IMPORTER_VERSION,
        "role_options": ROLE_OPTIONS,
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


@app.get("/app")
@login_required
def dashboard():
    candidates = candidates_snapshot()
    pipeline = {stage: [] for stage in ("Applied", "Screening", "Interview", "Offer")}
    for candidate in candidates:
        pipeline.setdefault(candidate["stage"], []).append(candidate)

    return render_template(
        "dashboard.html",
        page="dashboard",
        user=current_user(),
        candidates=candidates,
        pipeline=pipeline,
        roles=ROLES,
        interviews=INTERVIEWS,
        activity=ACTIVITY,
        stats={
            "open_roles": len(ROLES),
            "active_candidates": len(candidates),
            "interviews": 14,
            "offers": sum(1 for c in candidates if c["stage"] == "Offer"),
        },
    )


@app.get("/app/candidates")
@login_required
def candidates_page():
    stage_filter = (request.args.get("stage") or "").strip()
    if stage_filter not in {"Applied", "Screening", "Interview", "Offer"}:
        stage_filter = ""

    candidates = candidates_snapshot()
    if stage_filter:
        candidates = [c for c in candidates if c["stage"] == stage_filter]

    return render_template(
        "candidates.html",
        page="candidates",
        user=current_user(),
        candidates=candidates,
        stage_filter=stage_filter,
        total_candidates=len(CANDIDATE_ORDER),
    )


@app.get("/app/candidates/<candidate_id>")
@login_required
def candidate_page(candidate_id):
    candidate = candidate_snapshot(candidate_id)
    if candidate is None:
        abort(404)
    return render_template(
        "candidate_detail.html",
        page="candidates",
        user=current_user(),
        candidate=candidate,
    )


@app.get("/app/roles")
@login_required
def roles_page():
    candidates = candidates_snapshot()
    role_counts = {}
    for candidate in candidates:
        role_counts[candidate["role"]] = role_counts.get(candidate["role"], 0) + 1
    return render_template(
        "roles.html",
        page="roles",
        user=current_user(),
        roles=ROLES,
        role_counts=role_counts,
    )


@app.get("/app/interviews")
@login_required
def interviews_page():
    return render_template(
        "interviews.html",
        page="interviews",
        user=current_user(),
        interviews=INTERVIEWS,
    )


@app.get("/app/settings")
@login_required
def settings_page():
    return render_template(
        "settings.html",
        page="settings",
        user=current_user(),
    )


# ---------------------------------------------------------------------------
# Candidate API
# ---------------------------------------------------------------------------


@app.get("/api/candidates")
@login_required
def api_candidates():
    return jsonify({"ok": True, "candidates": candidates_snapshot()})


@app.get("/api/candidates/<candidate_id>")
@login_required
def api_candidate(candidate_id):
    candidate = candidate_snapshot(candidate_id)
    if candidate is None:
        return api_error("Candidate not found.", 404)
    return jsonify({"ok": True, "candidate": candidate})


@app.post("/api/candidates")
@login_required
def api_upload_candidate():
    upload = request.files.get("resume")
    if upload is None or not upload.filename:
        return api_error("Choose a DOCX resume to upload.")

    original_name = secure_filename(upload.filename)[:120] or "resume.docx"
    if not original_name.lower().endswith(".docx"):
        return api_error("HireFlow currently accepts DOCX resumes only.", 415)

    data = upload.stream.read(MAX_DOCX_BYTES + 1)
    if not data:
        return api_error("The uploaded file is empty.")
    if len(data) > MAX_DOCX_BYTES:
        return api_error("The resume must be 8 MB or smaller.", 413)
    if not data.startswith(b"PK\x03\x04"):
        return api_error("The uploaded file is not a DOCX document.", 415)

    role = (request.form.get("role") or "General application").strip()
    if role not in ROLE_OPTIONS:
        role = "General application"

    stored_path = UPLOAD_DIR / f"{secrets.token_hex(10)}.docx"
    try:
        stored_path.write_bytes(data)
    except OSError as error:
        app.logger.error("Could not store uploaded resume: %s", error)
        return api_error("The resume could not be stored. Please try again.", 500)

    try:
        parts = validate_docx_archive(stored_path)
        if MODE == "secure":
            validate_docx_secure(stored_path, parts)
    except UnsafeDocumentError as error:
        stored_path.unlink(missing_ok=True)
        app.logger.info("Uploaded DOCX rejected at intake: %s", error)
        return api_error("This file is not a supported DOCX document.", 400)
    except Exception as error:  # noqa: BLE001 - malformed archives surface in many ways
        stored_path.unlink(missing_ok=True)
        app.logger.info("Uploaded DOCX could not be inspected: %s", type(error).__name__)
        return api_error("This file is not a supported DOCX document.", 400)

    candidate_id = f"c-{secrets.token_hex(6)}"
    candidate = {
        "id": candidate_id,
        "name": display_name_from_filename(original_name),
        "role": role,
        "stage": "Applied",
        "status": "queued",
        "source": "Direct upload",
        "uploaded_at": datetime.now().strftime("%b %d, %H:%M"),
        "filename": original_name,
        "size_label": f"{max(1, round(len(data) / 1024))} KB",
        "keyword_hits": [],
        "page_count": 0,
        "match": 0,
        "message": "Queued for screening.",
    }

    with STATE_LOCK:
        CANDIDATES[candidate_id] = candidate
        CANDIDATE_ORDER.insert(0, candidate_id)

    SCREENING_QUEUE.put((candidate_id, str(stored_path)))

    return (
        jsonify(
            {
                "ok": True,
                "candidate": candidate_public(candidate),
                "message": "Resume queued for screening.",
            }
        ),
        202,
    )


# ---------------------------------------------------------------------------
# Headers and error handlers
# ---------------------------------------------------------------------------


@app.get("/healthz")
def healthz():
    return jsonify(
        {
            "ok": True,
            "product": "HireFlow",
            "mode": MODE,
            "importer": config.IMPORTER_NAME,
        }
    )


@app.after_request
def add_lab_headers(response):
    response.headers["X-Lab-Mode"] = MODE_LABEL
    response.headers["X-Product"] = "HireFlow"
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
        return api_error("The resume must be 8 MB or smaller.", 413)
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
