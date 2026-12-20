FROM python:3.13-slim

WORKDIR /app

RUN apt-get update && \
    apt-get install -y --no-install-recommends gcc libxml2-dev libxslt1-dev && \
    rm -rf /var/lib/apt/lists/*

COPY requirements.txt requirements-local-ai.txt ./
RUN pip install --no-cache-dir -r requirements.txt

# Optional: install local FLAN AI dependencies (~2GB+)
# Build with --build-arg INSTALL_LOCAL_AI=true to include them
ARG INSTALL_LOCAL_AI=false
RUN if [ "$INSTALL_LOCAL_AI" = "true" ]; then \
      pip install --no-cache-dir -r requirements-local-ai.txt; \
    fi

COPY . .

RUN useradd --create-home --shell /usr/sbin/nologin shadowhorn && \
    mkdir -p /app/osint_results && \
    chown -R shadowhorn:shadowhorn /app

USER shadowhorn

EXPOSE 5000

ENV MONGO_URI=mongodb://mongo:27017/
ENV FLASK_DEBUG=false

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5000/api/health', timeout=3)" || exit 1

CMD ["sh", "-c", "gunicorn --bind 0.0.0.0:5000 --workers ${GUNICORN_WORKERS:-2} --timeout ${GUNICORN_TIMEOUT:-300} app:app"]
