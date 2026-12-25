# syntax=docker/dockerfile:1

# The vulnerable stack intentionally reproduces a stock Ubuntu 22.04 server:
# ImageMagick 6.9.11-60 (Ubuntu package) + Ghostscript 9.55.0 + Ubuntu's default
# policy.xml. Both packages are pinned to a fixed Ubuntu archive snapshot.
FROM ubuntu:22.04@sha256:f8094bc50f643efc04935a4bc01e4050c7e117cfaefc6653c8215aa876f7762f AS base

ENV DEBIAN_FRONTEND=noninteractive \
    LANG=C.UTF-8 \
    LC_ALL=C.UTF-8 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# Bootstrap TLS trust, then pin all remaining packages to the 2026-12-24 jammy
# snapshot so the lab is reproducible. The stock Ubuntu policy.xml installed by
# imagemagick-6-common is left untouched and used in MODE=vulnerable.
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && sed -i -E 's#https?://(archive|security)\.ubuntu\.com/ubuntu/?#https://snapshot.ubuntu.com/ubuntu/20261224T000000Z/#g' /etc/apt/sources.list \
    && apt-get update \
    && apt-get install -y --no-install-recommends \
        imagemagick-6.q16=8:6.9.11.60+dfsg-1.3ubuntu0.22.04.5 \
        libmagickcore-6.q16-6-extra=8:6.9.11.60+dfsg-1.3ubuntu0.22.04.5 \
        ghostscript=9.55.0~dfsg1-0ubuntu5.15 \
        fonts-dejavu-core \
        python3 \
        python3-flask \
        python3-gunicorn \
        tesseract-ocr \
        tesseract-ocr-eng \
    && rm -rf /var/lib/apt/lists/*

RUN groupadd --system frameflow \
    && useradd --system --gid frameflow --home-dir /home/frameflow --create-home --shell /usr/sbin/nologin frameflow

FROM base AS runtime

WORKDIR /app

COPY shared/python/lab_logging.py /app/lab_logging.py
COPY labs/09-file-upload/upload-01-imagetragick2/app/ /app/

RUN set -eux; \
    mkdir -p /opt/frameflow /srv/frameflow/private; \
    cp /etc/ImageMagick-6/policy.xml /opt/frameflow/policy-ubuntu-default.xml; \
    cp /app/policies/policy-secure.xml /opt/frameflow/policy-secure.xml; \
    cp /app/secret/launch-token.txt /srv/frameflow/private/launch-token.txt; \
    rm -rf /app/secret /app/policies; \
    chmod +x /app/entrypoint.sh; \
    chown -R frameflow:frameflow /app; \
    chown root:frameflow /srv/frameflow/private /srv/frameflow/private/launch-token.txt; \
    chmod 750 /srv/frameflow/private; \
    chmod 640 /srv/frameflow/private/launch-token.txt; \
    chown root:root /opt/frameflow /opt/frameflow/*.xml; \
    chmod 644 /opt/frameflow/*.xml; \
    sha256sum /opt/frameflow/policy-ubuntu-default.xml /opt/frameflow/policy-secure.xml > /opt/frameflow/policy-sha256.txt

EXPOSE 5000

HEALTHCHECK --interval=5s --timeout=3s --start-period=10s --retries=12 \
    CMD ["python3", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5000/healthz').read()"]

# entrypoint.sh selects the policy.xml for MODE, creates /tmp dirs, then drops
# privileges to the frameflow user before starting Gunicorn.
CMD ["/app/entrypoint.sh"]
