"""Configure the shared JSON lab logger before database engines are created."""

import os
import sys

from lab_logging import configure_logging

_service = os.environ.get("SERVICE_NAME")
if not _service:
    _service = "race02-worker" if "worker" in os.path.basename(sys.argv[0]) else "race02-app"

configure_logging(service=_service, mode=os.environ.get("MODE", "vulnerable"))
