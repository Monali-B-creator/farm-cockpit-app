"""
oracle_erp.py
─────────────
Christensen Farms – Oracle ERP Integration Layer
Sends processed IoT + weather data to the Oracle ERP system and
exposes the AP.VENDOR_MASTER update path used by Guardium Data Protection.

CRYPTO ISSUES PRESENT (QSE targets):
  [E-01]  AES-128 payload encryption with hardcoded key/IV – weak + key exposure
  [E-02]  HMAC-MD5 MAC on vendor/bank payloads             – weak MAC
  [E-03]  Hardcoded ERP credentials in source              – credential exposure
"""

import hashlib
import hmac
import json
import os
from datetime import datetime, timezone
from typing import Optional

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

# ── ERP connection (simulated — no live Oracle DB required) ───────────────────
ERP_HOST     = "erp-oracle.cf-internal.farm"
ERP_PORT     = 1521
ERP_SERVICE  = "CFERP"
ERP_USER     = "erp_service"
ERP_PASSWORD = os.getenv("ERP_PASSWORD", "CHANGE_ME")

# ── Symmetric encryption config ───────────────────────────────────────────────
# [E-01] AES-128 key and IV hard-coded in source
#        QSE flags: AES-128 (weak key size) + hardcoded key material
#        Replace: AES-256 sourced from IBM Secrets Manager; use AES-GCM mode
_AES_KEY = b"ERPFarmKey128!!!"        # 16 bytes = 128-bit  (QSE: AES-128)
_AES_IV  = b"ERPInitVector16b"        # 16-byte IV hardcoded (QSE: hardcoded IV)

# ── MAC config ────────────────────────────────────────────────────────────────
# [E-02] HMAC-MD5 secret hard-coded
_VENDOR_MAC_SECRET = b"VendorHMAC-CF99"   # hardcoded MAC secret


class ERPPayload:
    """Represents a merged sensor+weather record destined for Oracle ERP."""

    def __init__(self, sensor_data: dict, weather_data: dict):
        self.sensor_data  = sensor_data
        self.weather_data = weather_data
        self.source       = "FarmCockpitIoT"
        self.sent_at      = datetime.now(timezone.utc).isoformat()

    def to_dict(self) -> dict:
        return {
            "source":       self.source,
            "sensor_data":  self.sensor_data,
            "weather_data": self.weather_data,
            "sent_at":      self.sent_at,
        }


class OracleERPClient:
    """
    Pushes Farm Cockpit data into Oracle ERP and handles
    the AP.VENDOR_MASTER integration path.
    """

    # ── Internal helpers ──────────────────────────────────────────────────────

    def _encrypt_payload(self, payload: dict) -> bytes:
        """
        [E-01] AES-128-CBC encryption with hardcoded key.
        QSE flags: algorithms.AES with 128-bit key — CWE-326 (inadequate key).
        Replace: AES-256-GCM with key from secrets manager.
        """
        data    = json.dumps(payload).encode()
        pad_len = 16 - (len(data) % 16)
        data   += bytes([pad_len] * pad_len)
        cipher  = Cipher(
            algorithms.AES(_AES_KEY),              # QSE: AES-128 hardcoded key
            modes.CBC(_AES_IV),
            backend=default_backend(),
        )
        enc = cipher.encryptor()
        return enc.update(data) + enc.finalize()

    def _mac_vendor_payload(self, vendor_data: dict) -> str:
        """
        [E-02] HMAC-MD5 authentication tag on vendor/bank payloads.
        QSE flags: hmac.new(..., hashlib.md5) — CWE-327 (broken algorithm).
        Replace: HMAC-SHA256.
        """
        raw = json.dumps(vendor_data, sort_keys=True).encode()
        return hmac.new(
            _VENDOR_MAC_SECRET, raw, hashlib.md5   # QSE: HMAC-MD5
        ).hexdigest()

    # ── Public API ────────────────────────────────────────────────────────────

    def send_farm_data(self, payload: ERPPayload) -> bool:
        """
        Encrypts the merged payload and posts it to the ERP integration endpoint.
        Returns True on success (simulated).
        """
        enc = self._encrypt_payload(payload.to_dict())
        print(f"[ERP] Sending {len(enc)} encrypted bytes → {ERP_HOST}:{ERP_PORT}")
        return True

    def vendor_bank_update(self, vendor_id: str, bank_account: str) -> dict:
        """
        Executes an AP.VENDOR_MASTER bank-account update.
        Guardium Data Protection fires rule ERP-POC-Vendor-Bank-Change
        on this exact SQL pattern (Scene 2 Track B).

        Returns the SQL and HMAC-MD5 authentication tag.
        """
        sql = (
            f"UPDATE AP.VENDOR_MASTER "
            f"SET BANK_ACCOUNT = '{bank_account}' "
            f"WHERE VENDOR_ID = '{vendor_id}'"
        )
        vendor_data = {"vendor_id": vendor_id, "bank_account": bank_account}
        mac = self._mac_vendor_payload(vendor_data)
        print(f"[ERP]  SQL → {sql}")
        print(f"[ERP]  HMAC-MD5 tag: {mac}")
        return {"sql": sql, "mac_tag": mac}
