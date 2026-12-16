FROM public.ecr.aws/docker/library/python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

COPY requirements.txt /app/requirements.txt
COPY platform/requirements.txt /app/platform-requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt -r /app/platform-requirements.txt

# The platform reuses the existing Hold email engine (hold.engine).
COPY hold /app/hold
COPY platform/hold_platform /app/hold_platform

RUN useradd --create-home --uid 10001 --shell /usr/sbin/nologin hold \
    && chown -R hold:hold /app
USER hold

EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=3)" || exit 1

CMD ["uvicorn", "hold_platform.api:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers"]
