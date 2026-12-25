"""Configure the shared JSON lab logger before any Flask objects are created."""

import os

from lab_logging import configure_logging

configure_logging(
    service=os.environ.get("SERVICE_NAME", "upload01-app"),
    mode=os.environ.get("MODE", "vulnerable"),
)
