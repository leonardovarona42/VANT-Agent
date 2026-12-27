FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /opt/vant-agent

RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN python -m pip install --no-cache-dir -r requirements.txt pytest pytest-mock \
    && groupadd --system vant \
    && useradd --system --gid vant --home-dir /nonexistent vant

COPY vant ./vant
COPY tests ./tests
COPY docker/evaluation/verify_log_collection.py ./verify_log_collection.py

USER vant

CMD ["sh", "-c", "python -m pytest /opt/vant-agent/tests -q && python /opt/vant-agent/verify_log_collection.py"]
