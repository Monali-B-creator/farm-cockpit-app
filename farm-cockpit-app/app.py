"""
app.py
──────
Christensen Farms – Farm Cockpit IoT Pipeline
Entry point that wires together all pipeline modules and runs one
end-to-end cycle: collect → publish → fetch weather → push ERP → ingest.

Run:
    python app.py
    python app.py --vendor-update   # also triggers the AP.VENDOR_MASTER path
"""

import argparse
import json
import sys
from datetime import datetime, timezone

from sensor_gateway   import SensorGateway, SensorReading
from weather_client   import WeatherAPIClient
from oracle_erp       import OracleERPClient, ERPPayload
from watsonx_pipeline import WatsonxPipeline, PipelineRecord
from crypto_utils     import insecure_random_token

# ── Simulated sensor readings (replace with live device SDK in production) ────
_DEMO_SENSORS = [
    {"device_id": "CF-SENSOR-A7-001", "zone": "Zone-A7",
     "temp_c": 24.3, "humidity_pct": 62.1, "soil_moisture": 45.8},
    {"device_id": "CF-SENSOR-B3-002", "zone": "Zone-B3",
     "temp_c": 21.7, "humidity_pct": 70.5, "soil_moisture": 38.2},
]


def run_pipeline(vendor_update: bool = False):
    print("=" * 64)
    print("  Cristensen Farms – Farm Cockpit IoT Pipeline")
    print(f"  Run ID : {insecure_random_token(12)}")   # predictable PRNG (C-02)
    print(f"  Started: {datetime.now(timezone.utc).isoformat()}")
    print("=" * 64)

    gateway       = SensorGateway()
    weather_client = WeatherAPIClient()
    erp_client    = OracleERPClient()
    pipeline      = WatsonxPipeline()

    # ── Step 1 · Collect and publish sensor readings ──────────────────────────
    sensor_readings = []
    for s in _DEMO_SENSORS:
        reading = SensorReading(**s)
        gateway.publish(reading)                   # SHA-1 hash + DES encrypt
        sensor_readings.append(reading)

    # ── Step 2 · Fetch weather data ───────────────────────────────────────────
    weather, checksum = weather_client.fetch_with_checksum()  # MD5 checksum
    print(f"[WEATHER] Condition: {weather.condition}  md5={checksum[:10]}…")

    # ── Step 3 · Push merged data to Oracle ERP ───────────────────────────────
    erp_payload = ERPPayload(
        sensor_data  = sensor_readings[0].to_dict(),
        weather_data = weather.to_dict(),
    )
    erp_client.send_farm_data(erp_payload)         # AES-128 hardcoded key

    # ── Step 4 (optional) · AP.VENDOR_MASTER update (GDP demo trigger) ────────
    if vendor_update:
        print("\n[ERP]  ── Vendor bank-account update (Scene 2 Track B) ──")
        result = erp_client.vendor_bank_update(
            vendor_id    = "V-10042",
            bank_account = "9999999999",            # HMAC-MD5 signed
        )
        print(f"[ERP]  GDP rule ERP-POC-Vendor-Bank-Change will fire on:\n"
              f"       {result['sql']}")

    # ── Step 5 · Ingest into watsonx.data ─────────────────────────────────────
    record = PipelineRecord(
        sensor_data  = sensor_readings[0].to_dict(),
        weather_data = weather.to_dict(),
        erp_ref      = "CFERP-RUN-001",
    )
    pipeline.write(record)                         # ECDH P-256 session key

    print("\n[DONE] Pipeline cycle complete.")
    print("       QSE CBOM: run IBM Quantum Safe Explorer against this repo.")
    print("       GCM upload: python upload_cbom_to_gcm.py --dry-run")


def main():
    parser = argparse.ArgumentParser(
        description="Cristensen Farms Farm Cockpit IoT Pipeline"
    )
    parser.add_argument(
        "--vendor-update",
        action="store_true",
        help="Also trigger the AP.VENDOR_MASTER update (Scene 2 Track B / GDP demo)",
    )
    args = parser.parse_args()
    run_pipeline(vendor_update=args.vendor_update)


if __name__ == "__main__":
    main()
print("Jenkins Auto Build Test")