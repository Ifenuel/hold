FROM python:3.12-slim

WORKDIR /app
COPY hold_bridge.py executor.py ./
RUN useradd --system --no-create-home edge && mkdir -p /var/lib/hold-edge && chown -R edge:edge /var/lib/hold-edge
USER edge
ENV PYTHONUNBUFFERED=1
CMD ["python", "hold_bridge.py"]
