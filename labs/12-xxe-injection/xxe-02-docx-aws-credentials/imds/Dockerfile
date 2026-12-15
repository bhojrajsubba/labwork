FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY server.py ./

EXPOSE 80

# This mock appliance binds privileged port 80 to mirror the real IMDS address
# 169.254.169.254. It has no host ports, no writable state, and serves only
# synthetic lab values. A production metadata service would never be a normal
# application container.
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1/healthz').read()"]

CMD ["python", "server.py"]
