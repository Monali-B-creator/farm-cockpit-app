# Cristensen Farms – Farm Cockpit IoT Pipeline

## Overview

The **Farm Cockpit IoT Pipeline** connects Cristensen Farms' field infrastructure to the Oracle ERP system and IBM watsonx.data platform. It collects soil, temperature, and humidity readings from field sensors, correlates them with live weather data, and feeds the combined dataset into the Farm Cockpit AI for precision-agriculture recommendations.

```
IoT Sensors (MQTT)
      │
      ▼
sensor_gateway.py          ← field sensor collection + MQTT publish
      │
weather_client.py          ← external weather API fetch
      │
oracle_erp.py              ← Oracle ERP integration (AP module)
      │
watsonx_pipeline.py        ← watsonx.data lakehouse ingest
      │
      ▼
Farm Cockpit AI
```

## Repository structure

```
farm-cockpit-app/
│
├── app.py                  Entry point — wires all modules, runs one pipeline cycle
├── sensor_gateway.py       IoT sensor reader + MQTT publisher
├── weather_client.py       External weather API client
├── oracle_erp.py           Oracle ERP / AP.VENDOR_MASTER integration
├── crypto_utils.py         Shared cryptographic utilities (key gen, signing, PRNG)
├── tls_config.py           TLS/SSL context factory for all outbound connections
├── watsonx_pipeline.py     watsonx.data ingest pipeline
│
├── config.yaml             Application configuration (no secrets)
├── requirements.txt        Python dependencies
├── Dockerfile              Container image definition
└── docker-compose.yml      Local / demo orchestration
```

## Quick start

### Run locally

```bash
pip install -r requirements.txt
python app.py
```

To also trigger the AP.VENDOR_MASTER update path (used in IBM Guardium GDP demo):

```bash
python app.py --vendor-update
```

### Run with Docker

```bash
docker build -t cf-farm-cockpit:1.0.0 .
docker run --rm \
  -e ERP_PASSWORD=<secret> \
  -e WEATHER_API_TOKEN=<token> \
  cf-farm-cockpit:1.0.0
```

### Run with docker-compose

```bash
# Normal pipeline run
docker-compose up farm-cockpit

# GDP demo — includes vendor bank-account update trigger
docker-compose --profile gdp-demo up
```

## Environment variables

| Variable | Required | Description |
|---|---|---|
| `ERP_PASSWORD` | Yes | Oracle ERP service account password |
| `WEATHER_API_TOKEN` | Yes | CF weather API bearer token |
| `WATSONX_PROJECT_ID` | No | watsonx.data project ID (default in config.yaml) |
| `WATSONX_INGEST_URL` | No | watsonx.data ingest endpoint |
| `MQTT_BROKER` | No | MQTT broker URL |
| `CF_ENV` | No | `production` / `staging` / `demo` |

## Security posture (IBM Guardium integration)

This repository is scanned by **IBM Quantum Safe Explorer (QSE)** to produce a Cryptographic Bill of Materials (CBOM). The CBOM is uploaded to **IBM Guardium Cryptography Manager (GCM)** for live posture tracking.

Known cryptographic findings are tracked in `config.yaml` under `crypto.known_weak_algorithms` and in the internal security backlog (CF-SEC-003x series).

| Finding | File | Tracked | Target |
|---|---|---|---|
| RSA-2048 device signing key | `sensor_gateway.py` | CF-SEC-0031 | ML-DSA-65 |
| SHA-1 sensor integrity hash | `sensor_gateway.py` | CF-SEC-0032 | SHA-256 |
| AES-128 hardcoded key | `oracle_erp.py` | CF-SEC-0033 | AES-256-GCM + secrets manager |
| TLS 1.0 ERP gateway context | `tls_config.py` | CF-SEC-0038 | TLS 1.3 |
| ECDH P-256 session key | `crypto_utils.py` | CF-SEC-0039 | ML-KEM-768 |

### Upload CBOM to Guardium Cryptography Manager

After running a QSE scan, upload the resulting CBOM:

```bash
python ../cf-iot-demo/upload_cbom_to_gcm.py \
  --gcm-host https://gcm.cf-demo.ibm.com \
  --api-key  <gcm-api-key> \
  --git-url  https://github.com/cristensen-farms/farm-cockpit \
  --cbom     <path-to-qse-cbom.json>
```

## Data flows

| Source | Protocol | Encryption | Status |
|---|---|---|---|
| IoT sensors → MQTT broker | MQTT over TLS | TLS 1.2 / ECDHE-RSA-AES128 | ⚠ Quantum-strength LOW — QSR proxy planned |
| weather API | HTTPS | TLS 1.0 | ⚠ Deprecated — CF-SEC-0042 |
| ERP integration gateway | HTTPS | TLS 1.0 + RC4 | ⚠ Policy violation — CF-SEC-0038 |
| watsonx.data ingest | HTTPS | TLS (dev: no cert check) | ⚠ Dev only — enforce in prod |

## Contributing

Internal Cristensen Farms Engineering — contact the Platform Security team before modifying any file in this repository that touches cryptographic primitives.
