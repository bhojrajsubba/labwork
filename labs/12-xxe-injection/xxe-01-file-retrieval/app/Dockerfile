FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

RUN groupadd --system appgroup \
    && useradd --system --gid appgroup --create-home appuser

COPY requirements.txt ./
RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir -r requirements.txt

COPY . .

# The flag fixture is moved outside the web root and made readable only by
# the application group. The web app itself never opens this file.
RUN mkdir -p /srv/meridian/private /app/uploads \
    && mv /app/private/billing-export.key /srv/meridian/private/billing-export.key \
    && rmdir /app/private \
    && chown -R root:appgroup /srv/meridian \
    && chown -R appuser:appgroup /app/uploads \
    && chmod 750 /srv/meridian /srv/meridian/private \
    && chmod 640 /srv/meridian/private/billing-export.key

USER appuser

EXPOSE 5000

HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5000/').read()"]

CMD ["gunicorn", "--bind", "0.0.0.0:5000", "--workers", "1", "--threads", "4", "--access-logfile", "-", "server:app"]
