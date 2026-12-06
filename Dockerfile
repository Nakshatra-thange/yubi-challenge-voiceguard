FROM python:3.12.8-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONHASHSEED=0 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONPATH=/app/src

WORKDIR /app

COPY requirements-dev.lock ./
RUN pip install --require-hashes --no-deps -r requirements-dev.lock

COPY pyproject.toml README.md ./
COPY src ./src
COPY tests ./tests

RUN python -c "import voiceguard; voiceguard.load_policy()"

ENTRYPOINT ["python", "-m", "voiceguard"]
CMD ["run", "--calls", "100000", "--out", "/app/out", "--min-precision", "0.95", "--min-recall", "0.90"]
