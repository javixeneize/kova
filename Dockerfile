# Official Kova Collector & Dashboard image (kova-server)
FROM python:3.12-slim

LABEL org.opencontainers.image.title="Kova Collector & Dashboard" \
      org.opencontainers.image.description="Runtime IAST + RASP collector and dashboard for Java, Node.js, Python, and Go" \
      org.opencontainers.image.source="https://github.com/javixeneize/kova" \
      org.opencontainers.image.licenses="MIT"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    IAST_SERVER_HOST=0.0.0.0 \
    IAST_SERVER_PORT=8800 \
    IAST_SERVER_DB=/data/iast.db \
    IAST_SERVER_ALLOWED_HOSTS=kova-server

WORKDIR /opt/kova

COPY pyproject.toml LICENSE README.md ./
COPY iast_agent ./iast_agent
COPY iast_server ./iast_server

RUN pip install --no-cache-dir ".[server]" \
    && useradd --system --uid 10001 --create-home --home-dir /home/kova kova \
    && mkdir -p /data \
    && chown -R kova:kova /data /opt/kova

USER kova
VOLUME ["/data"]
EXPOSE 8800

HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8800/', timeout=2)" || exit 1

ENTRYPOINT ["kova-server"]
