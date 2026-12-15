"""Meridian workspace configuration.

The billing export worker reads the signing key directly from this path.
The web application never serves this file.
"""

APP_NAME = "Meridian"
WORKSPACE_NAME = "Meridian Labs"

BILLING_EXPORT_KEY_PATH = "/srv/meridian/private/billing-export.key"
BILLING_EXPORT_SIGNING_ALGORITHM = "RS256"
BILLING_EXPORT_ISSUER = "billing-export.meridian.internal"

UPLOAD_DIR = "/app/uploads"
MAX_LOGO_BYTES = 1048576
