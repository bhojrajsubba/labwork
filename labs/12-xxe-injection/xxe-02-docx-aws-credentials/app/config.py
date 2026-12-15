"""HireFlow workspace configuration.

The document importer is intentionally small. It extracts text from DOCX
resumes so the product can keyword-match candidates. The extracted text is
never shown in the UI or returned by the API.
"""

APP_NAME = "HireFlow"
WORKSPACE_NAME = "Northstar Talent"
IMPORTER_NAME = "docx-core"
IMPORTER_VERSION = "1.8.3"

UPLOAD_DIR = "/app/uploads"

MAX_DOCX_BYTES = 8 * 1024 * 1024
MAX_XML_PART_BYTES = 8 * 1024 * 1024
MAX_ENTITY_BYTES = 1024 * 1024
REMOTE_ENTITY_TIMEOUT = 5
REMOTE_ENTITY_USER_AGENT = "HireFlow-DocxImporter/1.8.3"
