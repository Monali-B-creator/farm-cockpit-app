"""
sensor_gateway.py
─────────────────
Christensen Farms – IoT Sensor Gateway Client
Reads temperature, humidity, and soil-moisture from field sensors
and signs + publishes readings to the MQTT broker.

CRYPTO ISSUES PRESENT (QSE targets):
  [S-01]  RSA-2048 device-identity signing key   – not quantum-safe
  [S-02]  SHA-1 integrity hash on each reading   – collision-vulnerable
  [S-03]  DES/3DES payload encryption for MQTT   – broken cipher
  [S-04]  Hardcoded DES key in source            – key exposure
"""

import hashlib
import json
import struct
from datetime import datetime, timezone

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

# ── Device identity key (generated once per gateway instance) ─────────────────
# [S-01] RSA-2048 is not quantum-safe; minimum for PQC migration is ML-DSA-65
_DEVICE_SIGNING_KEY = rsa.generate_private_key(
    public_exponent=65537,
    key_size=2048,               # QSE: RSA-2048 — CWE-327 / Not Quantum Safe
    backend=default_backend(),
)

# [S-03][S-04] 3DES key hard-coded — should come from a secrets manager
_MQTT_DES_KEY = b"SnsrKey!"      # 64-bit key (QSE: DES + hardcoded)
_MQTT_DES_IV  = b"IVect8by"      # 64-bit IV  (QSE: hardcoded IV)


class SensorReading:
    """Value object for a single field-sensor snapshot."""

    def __init__(self, device_id: str, zone: str, temp_c: float,
                 humidity_pct: float, soil_moisture: float):
        self.device_id     = device_id
        self.zone          = zone
        self.temp_c        = temp_c
        self.humidity_pct  = humidity_pct
        self.soil_moisture = soil_moisture
        self.timestamp     = datetime.now(timezone.utc).isoformat()

    def to_dict(self) -> dict:
        return {
            "device_id":     self.device_id,
            "zone":          self.zone,
            "temp_c":        self.temp_c,
            "humidity_pct":  self.humidity_pct,
            "soil_moisture": self.soil_moisture,
            "timestamp":     self.timestamp,
        }


class SensorGateway:
    """
    Collects readings from field sensors and publishes them to the
    MQTT broker at mqtts://iot-gw.cf-farm.io:8883.
    """

    MQTT_TOPIC = "cf/sensors/field"

    def hash_reading(self, reading: SensorReading) -> str:
        """
        [S-02] SHA-1 integrity fingerprint.
        QSE flags: hashlib.sha1 — CWE-327 (broken algorithm) + CWE-328 (weak hash).
        Replace with hashlib.sha256 or SHA-3.
        """
        raw = json.dumps(reading.to_dict(), sort_keys=True).encode()
        return hashlib.sha1(raw).hexdigest()          # QSE: SHA-1

    def sign_reading(self, reading: SensorReading) -> bytes:
        """
        [S-01] RSA-PKCS1v15 / SHA-1 signature for device authentication.
        QSE flags both: RSA-2048 (not quantum-safe) and SHA-1 (weak hash).
        """
        raw = json.dumps(reading.to_dict(), sort_keys=True).encode()
        return _DEVICE_SIGNING_KEY.sign(
            raw,
            padding.PKCS1v15(),
            hashes.SHA1(),                            # QSE: SHA-1 in signature
        )

    def encrypt_payload(self, data: bytes) -> bytes:
        """
        [S-03] 3DES-CBC payload encryption.
        QSE flags: TripleDES — CWE-327 (broken / risky cipher).
        Replace with AES-256-GCM.
        """
        cipher = Cipher(
            algorithms.TripleDES(_MQTT_DES_KEY * 3),  # QSE: TripleDES
            modes.CBC(_MQTT_DES_IV),
            backend=default_backend(),
        )
        enc = cipher.encryptor()
        pad_len = 8 - (len(data) % 8)
        data += bytes([pad_len] * pad_len)
        return enc.update(data) + enc.finalize()

    def publish(self, reading: SensorReading) -> bytes:
        """Builds an MQTT PUBLISH packet and returns the raw bytes."""
        integrity = self.hash_reading(reading)
        encrypted = self.encrypt_payload(json.dumps(reading.to_dict()).encode())
        topic_enc = self.MQTT_TOPIC.encode()
        header    = struct.pack(">H", len(topic_enc)) + topic_enc
        packet    = header + encrypted
        print(f"[SENSOR] {reading.device_id} zone={reading.zone} "
              f"sha1={integrity[:10]}… {len(packet)} bytes queued")
        return packet
