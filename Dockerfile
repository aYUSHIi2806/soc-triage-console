FROM python:3.10-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8000 \
    SOC_DB_PATH=/data/soc.db \
    SOC_LOAD_SAMPLE_DATA=true \
    SOC_RUN_INITIAL_TRIAGE=false \
    OLLAMA_BASE_URL=http://host.docker.internal:11434 \
    OLLAMA_MODEL=qwen3.5:4b

WORKDIR /app

# Create non-root runtime user and persistent SQLite volume mount directory
RUN groupadd --gid 10001 socgroup \
    && useradd --uid 10001 --gid socgroup --create-home --shell /bin/sh socuser \
    && mkdir -p /data \
    && chown -R socuser:socgroup /data /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY --chown=socuser:socgroup app/ ./app/
COPY --chown=socuser:socgroup rules/ ./rules/
COPY --chown=socuser:socgroup scripts/ ./scripts/
COPY --chown=socuser:socgroup data/ip_reputation.json ./data/ip_reputation.json
COPY --chown=socuser:socgroup data/raw/ ./data/raw/
COPY --chown=socuser:socgroup data/ground_truth/ ./data/ground_truth/

USER socuser

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD python -c "import os, urllib.request; port = os.environ.get('PORT', '8000'); urllib.request.urlopen(f'http://127.0.0.1:{port}/health', timeout=3)" || exit 1

CMD ["sh", "-c", "python -m scripts.load_sample_data && exec python -m uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000}"]
