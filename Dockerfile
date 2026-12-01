# Python 3.13, slim. Same image for local dev and hosting.
FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    GATEKEEPER_LLM_MODE=stub \
    GATEKEEPER_RUNS_DIR=/data/runs \
    GATEKEEPER_DB_PATH=/data/runs/gatekeeper.db

WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY gatekeeper_cloud ./gatekeeper_cloud
COPY policy.yaml ./
COPY fixtures ./fixtures

RUN mkdir -p /data/runs
EXPOSE 7860
CMD ["uvicorn", "gatekeeper_cloud.main:app", "--host", "0.0.0.0", "--port", "7860"]
