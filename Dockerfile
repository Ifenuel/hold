FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY hold ./hold
COPY demo ./demo
ENV HOLD_DATA_DIR=/data
VOLUME /data
EXPOSE 8000
CMD ["python", "-m", "hold.cli", "serve", "--host", "0.0.0.0", "--port", "8000", "--data-dir", "/data"]
