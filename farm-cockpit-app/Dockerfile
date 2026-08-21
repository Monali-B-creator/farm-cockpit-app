FROM python:3.11-slim

LABEL org.opencontainers.image.title="CF Farm Cockpit IoT Pipeline"
LABEL org.opencontainers.image.description="Cristensen Farms – IoT sensor → Oracle ERP → watsonx.data pipeline"
LABEL org.opencontainers.image.vendor="Cristensen Farms / IBM"
LABEL org.opencontainers.image.version="1.0.0"

# ── System dependencies ───────────────────────────────────────────────────────
RUN apt-get update && apt-get install -y --no-install-recommends \
        gcc \
        libssl-dev \
    && rm -rf /var/lib/apt/lists/*

# ── App user (non-root) ───────────────────────────────────────────────────────
RUN useradd --create-home --shell /bin/bash cfapp
WORKDIR /app

# ── Python dependencies ───────────────────────────────────────────────────────
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# ── Application source ────────────────────────────────────────────────────────
COPY sensor_gateway.py   .
COPY weather_client.py   .
COPY oracle_erp.py       .
COPY crypto_utils.py     .
COPY tls_config.py       .
COPY watsonx_pipeline.py .
COPY app.py              .
COPY config.yaml         .

# ── Runtime config ────────────────────────────────────────────────────────────
USER cfapp
ENV PYTHONUNBUFFERED=1
ENV CF_ENV=production

EXPOSE 8080

ENTRYPOINT ["python", "app.py"]
