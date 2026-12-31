FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app/ ./app/
COPY data/ ./data/

ENV LOG_FILE=/app/data/sample_logs.ndjson \
    QUARANTINE_DIR=/app/quarantine \
    PYTHONUNBUFFERED=1

RUN mkdir -p /app/quarantine /app/alerts

EXPOSE 8080

CMD ["python", "-m", "app.main"]
