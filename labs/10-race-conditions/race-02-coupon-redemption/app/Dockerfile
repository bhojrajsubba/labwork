FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

RUN groupadd --system appgroup \
    && useradd --system --gid appgroup --create-home appuser

COPY labs/10-race-conditions/race-02-coupon-redemption/app/requirements.txt ./
RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir -r requirements.txt

COPY shared/python/lab_logging.py /app/lab_logging.py
COPY labs/10-race-conditions/race-02-coupon-redemption/app/ /app/

RUN chmod +x /app/entrypoint.sh \
    && chown -R appuser:appgroup /app

USER appuser

EXPOSE 5000

HEALTHCHECK --interval=5s --timeout=3s --start-period=15s --retries=12 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5000/healthz').read()"]

# Multiple workers and threads are required so the app can accept a burst of
# concurrent coupon redemption requests while the worker finalizes them.
CMD ["/app/entrypoint.sh"]
