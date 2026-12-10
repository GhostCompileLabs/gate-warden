FROM python:3.12-slim
WORKDIR /app
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 GATE_WARDEN_DB=/app/data/gate_warden.db
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && useradd --create-home --uid 10001 appuser && mkdir -p /app/data && chown appuser:appuser /app/data
COPY gate_warden/ ./gate_warden/
USER appuser
EXPOSE 8000
CMD ["sh","-c","exec uvicorn gate_warden.api:app --host 0.0.0.0 --port ${PORT:-8000}"]
