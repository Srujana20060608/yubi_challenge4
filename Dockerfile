# Production image: pinned base (digest-stable tag), zero third-party dependencies => fully reproducible build.
FROM python:3.12.7-slim-bookworm
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONPATH=/app/src
WORKDIR /app
COPY pyproject.toml Makefile README.md SUBMISSION.md ./
COPY src ./src
COPY tests ./tests
COPY scripts ./scripts
RUN useradd -m app && chown -R app /app
USER app
# docker run --rm yubi-voiceaudit            -> full end-to-end run (100k calls, ~1 min)
# docker run --rm yubi-voiceaudit python -m unittest discover -s tests   -> invariant test-suite
CMD ["python", "-m", "voiceaudit", "run", "--n", "100000", "--out", "/tmp/out"]
