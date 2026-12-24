"""Perkwise configuration for the single-use coupon redemption race lab."""

import os
from urllib.parse import quote_plus

APP_NAME = "Perkwise"
APP_TAGLINE = "Rewards that feel like a perk."
PRODUCT_SLUG = "perkwise"
WORKSPACE_NAME = "Perkwise Rewards"
WORKSPACE_DOMAIN = "perkwise.test"

FLAG = "FLAG{race_c0up0n_d0ub1e_sp3nd}"

# Seeded accounts (synthetic lab credentials only).
CUSTOMER_EMAIL = "jamie.park@perkwise.test"
CUSTOMER_PASSWORD = "shopper123"
CUSTOMER_NAME = "Jamie Park"
CUSTOMER_TITLE = "Perkwise Member"

ADMIN_EMAIL = "dana.whitfield@perkwise.test"
ADMIN_PASSWORD = "PerkwiseAdmin!2026"
ADMIN_NAME = "Dana Whitfield"
ADMIN_TITLE = "Rewards Operations Lead"

TEAM = [
    {
        "email": CUSTOMER_EMAIL,
        "name": CUSTOMER_NAME,
        "title": CUSTOMER_TITLE,
        "role": "customer",
        "password": CUSTOMER_PASSWORD,
        "avatar_color": "#0f8b8d",
    },
    {
        "email": ADMIN_EMAIL,
        "name": ADMIN_NAME,
        "title": ADMIN_TITLE,
        "role": "admin",
        "password": ADMIN_PASSWORD,
        "avatar_color": "#ff5a36",
    },
]

# Single-use welcome coupon and the membership reward it protects.
COUPON_CODE = "WELCOME50"
COUPON_TITLE = "Welcome bonus"
COUPON_DESCRIPTION = "$50 wallet credit for new Perkwise members. One use per account."
COUPON_VALUE_CENTS = int(os.environ.get("COUPON_VALUE_CENTS", "5000"))
COUPON_MAX_USES = int(os.environ.get("COUPON_MAX_USES", "1"))

MEMBERSHIP_TIER = "founders-circle"
MEMBERSHIP_NAME = "Founders' Circle"
MEMBERSHIP_PRICE_CENTS = int(os.environ.get("MEMBERSHIP_PRICE_CENTS", "12000"))

# Async promo-review processing. The delay is the window that makes the race
# easy to observe; the vulnerability is the stale eligibility check and the
# non-atomic confirmation that follows it.
PROMO_REVIEW_DELAY_MS = int(os.environ.get("PROMO_REVIEW_DELAY_MS", "800"))
PROMO_WORKER_CONCURRENCY = max(1, int(os.environ.get("PROMO_WORKER_CONCURRENCY", "8")))
PROMO_WORKER_POLL_SECONDS = float(os.environ.get("PROMO_WORKER_POLL_SECONDS", "0.2"))
WORKER_HEARTBEAT_SECONDS = float(os.environ.get("WORKER_HEARTBEAT_SECONDS", "0.5"))
WORKER_READY_MAX_AGE_SECONDS = 5.0

DB_HOST = os.environ.get("DB_HOST", "race02-db")
DB_PORT = os.environ.get("DB_PORT", "5432")
DB_NAME = os.environ.get("DB_NAME", "perkwise")
DB_USER = os.environ.get("DB_USER", "perkwise")
DB_PASSWORD = os.environ.get("DB_PASSWORD", "perkwise")

_DEFAULT_DATABASE_URL = (
    f"postgresql+psycopg://{quote_plus(DB_USER)}:{quote_plus(DB_PASSWORD)}"
    f"@{DB_HOST}:{DB_PORT}/{quote_plus(DB_NAME)}"
)
DATABASE_URL = os.environ.get("DATABASE_URL", _DEFAULT_DATABASE_URL)
PSQL_DSN = os.environ.get(
    "PSQL_DSN", DATABASE_URL.replace("postgresql+psycopg://", "postgresql://")
)
