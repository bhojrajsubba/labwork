"""OrbitDesk configuration for the password-reset race condition lab."""

import os
from urllib.parse import quote_plus

APP_NAME = "OrbitDesk"
APP_TAGLINE = "Support that feels effortless."
PRODUCT_SLUG = "orbitdesk"
WORKSPACE_NAME = "Brightline Support"
WORKSPACE_DOMAIN = "brightline.support"

FLAG = "FLAG{race_nu11_r3s3t_t0k3n}"

# Seeded accounts (synthetic lab credentials only).
ADMIN_EMAIL = "priya.nair@brightline.support"
ADMIN_PASSWORD = "BrightlineAdmin!2026"
ADMIN_NAME = "Priya Nair"
ADMIN_TITLE = "Head of Support Operations"

AGENT_EMAIL = "jordan.lee@brightline.support"
AGENT_PASSWORD = "agent123"
AGENT_NAME = "Jordan Lee"
AGENT_TITLE = "Support Agent"

TEAM = [
    {
        "email": ADMIN_EMAIL,
        "name": ADMIN_NAME,
        "title": ADMIN_TITLE,
        "role": "admin",
        "password": ADMIN_PASSWORD,
        "avatar_color": "#ff5a36",
    },
    {
        "email": AGENT_EMAIL,
        "name": AGENT_NAME,
        "title": AGENT_TITLE,
        "role": "agent",
        "password": AGENT_PASSWORD,
        "avatar_color": "#0f8b8d",
    },
    {
        "email": "maya.patel@brightline.support",
        "name": "Maya Patel",
        "title": "Senior Support Agent",
        "role": "agent",
        "password": "Agent!Patel2026",
        "avatar_color": "#f2a541",
    },
    {
        "email": "theo.bennett@brightline.support",
        "name": "Theo Bennett",
        "title": "Escalations Specialist",
        "role": "agent",
        "password": "Agent!Bennett2026",
        "avatar_color": "#6c63a8",
    },
]

SEED_TICKETS = [
    {
        "subject": "Duplicate charge on annual renewal",
        "requester": "Sofia Ramirez",
        "requester_email": "sofia.ramirez@lumenmail.co",
        "priority": "High",
        "status": "Open",
        "category": "Billing",
        "assignee": "Jordan Lee",
        "hours_ago": 0.4,
    },
    {
        "subject": "SSO login loop for new hires",
        "requester": "Marcus Okafor",
        "requester_email": "marcus@northstarhq.io",
        "priority": "Urgent",
        "status": "Escalated",
        "category": "Access",
        "assignee": "Maya Patel",
        "hours_ago": 1.2,
    },
    {
        "subject": "Export CSV missing custom fields",
        "requester": "Hannah Kim",
        "requester_email": "hannah.kim@papertrail.studio",
        "priority": "Normal",
        "status": "Pending",
        "category": "Reporting",
        "assignee": "Jordan Lee",
        "hours_ago": 3.5,
    },
    {
        "subject": "Webhook retries to Slack failing",
        "requester": "Diego Alvarez",
        "requester_email": "diego@fieldnote.app",
        "priority": "High",
        "status": "Open",
        "category": "Integrations",
        "assignee": "Theo Bennett",
        "hours_ago": 5.1,
    },
    {
        "subject": "How do I change the workspace timezone?",
        "requester": "Avery Thompson",
        "requester_email": "avery@brightside.design",
        "priority": "Low",
        "status": "Pending",
        "category": "Workspace",
        "assignee": "Jordan Lee",
        "hours_ago": 9.0,
    },
    {
        "subject": "Agent seats added but not visible",
        "requester": "Noah Fischer",
        "requester_email": "noah@kestrelops.de",
        "priority": "Normal",
        "status": "Resolved",
        "category": "Billing",
        "assignee": "Maya Patel",
        "hours_ago": 22.0,
    },
    {
        "subject": "Mobile app crashes when adding macro",
        "requester": "Lena Park",
        "requester_email": "lena.park@mintlane.co",
        "priority": "High",
        "status": "Open",
        "category": "Mobile",
        "assignee": "Theo Bennett",
        "hours_ago": 27.0,
    },
    {
        "subject": "Request to enable audit log retention",
        "requester": "Owen Clarke",
        "requester_email": "owen@tidewaterlabs.com",
        "priority": "Normal",
        "status": "Pending",
        "category": "Security",
        "assignee": "Maya Patel",
        "hours_ago": 31.0,
    },
]

DB_HOST = os.environ.get("DB_HOST", "race01-db")
DB_PORT = os.environ.get("DB_PORT", "5432")
DB_NAME = os.environ.get("DB_NAME", "orbitdesk")
DB_USER = os.environ.get("DB_USER", "orbitdesk")
DB_PASSWORD = os.environ.get("DB_PASSWORD", "orbitdesk")

_DEFAULT_DATABASE_URL = (
    f"postgresql+psycopg://{quote_plus(DB_USER)}:{quote_plus(DB_PASSWORD)}"
    f"@{DB_HOST}:{DB_PORT}/{quote_plus(DB_NAME)}"
)
DATABASE_URL = os.environ.get("DATABASE_URL", _DEFAULT_DATABASE_URL)
PSQL_DSN = os.environ.get(
    "PSQL_DSN", DATABASE_URL.replace("postgresql+psycopg://", "postgresql://")
)

RESET_TTL_MINUTES = int(os.environ.get("RESET_TTL_MINUTES", "30"))

# The worker waits on LISTEN/NOTIFY and wakes periodically as a fallback.
WORKER_WAIT_SECONDS = float(os.environ.get("WORKER_WAIT_SECONDS", "0.5"))
WORKER_HEARTBEAT_SECONDS = float(os.environ.get("WORKER_HEARTBEAT_SECONDS", "0.5"))
WORKER_READY_MAX_AGE_SECONDS = 5.0
