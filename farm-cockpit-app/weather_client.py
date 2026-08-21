"""
weather_client.py
─────────────────
Christensen Farms – External Weather API Client
Fetches current weather conditions from the CF weather service
and returns a normalised dict for the Farm Cockpit pipeline.

CRYPTO ISSUES PRESENT (QSE targets):
  [W-01]  TLS 1.0 context via ssl.PROTOCOL_TLSv1  – deprecated protocol
  [W-02]  Certificate verification disabled        – CERT_NONE
  [W-03]  MD5 checksum on response payload         – broken hash
"""

import hashlib
import json
import os
import ssl
from datetime import datetime, timezone
from typing import Optional

# ── Endpoint ──────────────────────────────────────────────────────────────────
WEATHER_API_BASE  = "https://api.weather.cf-farm.io/v1"
WEATHER_API_TOKEN = os.getenv("WEATHER_API_TOKEN", "CHANGE_ME")


def _build_ssl_context() -> ssl.SSLContext:
    """
    [W-01] Creates an SSLContext that allows TLS 1.0.
    QSE flags: ssl.PROTOCOL_TLSv1 — deprecated, insecure.
    [W-02] Certificate verification is explicitly disabled.
    Replace with ssl.create_default_context() enforcing TLS 1.3.
    """
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)       # QSE: TLS 1.0 — CWE-327
    ctx.verify_mode = ssl.CERT_NONE                # QSE: no cert verification
    ctx.check_hostname = False
    return ctx


# Module-level SSL context shared by all WeatherAPIClient instances
_SSL_CTX = _build_ssl_context()


class WeatherReading:
    """Normalised weather snapshot from the CF weather service."""

    def __init__(self, temp_c: float, wind_kmh: float,
                 precipitation_mm: float, uv_index: int,
                 condition: str = "clear"):
        self.temp_c           = temp_c
        self.wind_kmh         = wind_kmh
        self.precipitation_mm = precipitation_mm
        self.uv_index         = uv_index
        self.condition        = condition
        self.fetched_at       = datetime.now(timezone.utc).isoformat()

    def to_dict(self) -> dict:
        return {
            "source":             "weather-api",
            "temp_c":             self.temp_c,
            "wind_kmh":           self.wind_kmh,
            "precipitation_mm":   self.precipitation_mm,
            "uv_index":           self.uv_index,
            "condition":          self.condition,
            "fetched_at":         self.fetched_at,
        }


class WeatherAPIClient:
    """
    HTTP client for the Cristensen Farms weather data feed.
    Uses the module-level _SSL_CTX (TLS 1.0, no cert verification).
    """

    def fetch(self, station_id: str = "CF-STATION-MN01") -> WeatherReading:
        """
        Simulates a request to WEATHER_API_BASE/current?station=<id>.
        In production this would open an SSL connection using _SSL_CTX.
        """
        # Simulated response — replace with urllib.request over _SSL_CTX
        return WeatherReading(
            temp_c=22.5,
            wind_kmh=14.0,
            precipitation_mm=0.0,
            uv_index=6,
            condition="partly_cloudy",
        )

    def checksum(self, reading: WeatherReading) -> str:
        """
        [W-03] MD5 response integrity check.
        QSE flags: hashlib.md5 — CWE-327 (broken algorithm).
        Replace with hashlib.sha256.
        """
        raw = json.dumps(reading.to_dict(), sort_keys=True).encode()
        return hashlib.md5(raw).hexdigest()        # QSE: MD5

    def fetch_with_checksum(self, station_id: str = "CF-STATION-MN01"):
        """Convenience: fetch + compute MD5 checksum in one call."""
        reading  = self.fetch(station_id)
        checksum = self.checksum(reading)
        print(f"[WEATHER] {station_id} temp={reading.temp_c}°C "
              f"md5={checksum[:10]}…")
        return reading, checksum
