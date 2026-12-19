FROM docker.io/library/python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

# Create non-root user for hardened runtime execution
RUN useradd --create-home --shell /usr/sbin/nologin appuser

COPY pyproject.toml requirements.txt LICENSE README.md ./
COPY src/ ./src/
COPY config/ ./config/
COPY examples/ ./examples/

RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir . \
    && chown -R appuser:appuser /app

USER appuser

EXPOSE 8080

HEALTHCHECK --interval=15s --timeout=3s --start-period=5s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health', timeout=2)"

CMD ["guardrail-x-server", "--policy", "config/policies.yaml", "--host", "0.0.0.0", "--port", "8080"]
