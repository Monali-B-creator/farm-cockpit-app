"""
watsonx_pipeline.py
───────────────────
Christensen Farms – watsonx.data Ingest Pipeline
Merges sensor and weather records and writes them to the
watsonx.data lakehouse for Farm Cockpit AI inference.

CRYPTO ISSUES PRESENT (QSE targets):
  [P-01]  ECDH secp256r1 session-key negotiation – not quantum-safe
  [P-02]  PBKDF2-HMAC with 1 000 iterations      – weak KDF
  [P-03]  Static KDF salt                         – weakens key derivation
"""

import json
from datetime import datetime, timezone
from typing import Any

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

# ── Watsonx endpoint ──────────────────────────────────────────────────────────
WATSONX_INGEST_URL = "https://wxdata.cf-demo.ibm.com/v1/ingest"
WATSONX_PROJECT_ID = "cf-farm-cockpit-ai-prod"

# ── [P-01] ECDH key for session establishment with watsonx.data ───────────────
# QSE flags: ec.SECP256R1() — Not Quantum Safe (CWE-327).
# Replace: ML-KEM-768 (Kyber) once IBM SDK ships JOSE/JWE PQC support.
_PIPELINE_ECDH_KEY = ec.generate_private_key(
    ec.SECP256R1(),                                # QSE: P-256 / secp256r1
    default_backend(),
)

# ── [P-03] Static KDF salt ────────────────────────────────────────────────────
# A static salt means every session that starts from the same ECDH shared secret
# derives the same session key — removes one layer of key-derivation randomness.
_KDF_SALT = b"CF-WatsonxSalt-v1"                  # QSE: static salt


class PipelineRecord:
    """Merged record written to the watsonx.data lakehouse."""

    def __init__(self, sensor_data: dict, weather_data: dict,
                 erp_ref: str = ""):
        self.sensor_data  = sensor_data
        self.weather_data = weather_data
        self.erp_ref      = erp_ref
        self.ingested_at  = datetime.now(timezone.utc).isoformat()

    def to_dict(self) -> dict:
        return {
            "sensor":      self.sensor_data,
            "weather":     self.weather_data,
            "erp_ref":     self.erp_ref,
            "ingested_at": self.ingested_at,
            "project_id":  WATSONX_PROJECT_ID,
        }


class WatsonxPipeline:
    """
    Handles the secure channel setup and record ingest for watsonx.data.
    """

    def _derive_session_key(self, peer_public_key: ec.EllipticCurvePublicKey) -> bytes:
        """
        [P-01][P-02][P-03] ECDH + PBKDF2 session-key derivation.

        Issues:
          - secp256r1 is not quantum-safe.
          - 1 000 PBKDF2 iterations is far below NIST SP 800-132 guidance.
          - Static salt (_KDF_SALT) shared across all sessions.

        QSE flags:
          - ec.SECP256R1() — Not Quantum Safe
          - PBKDF2HMAC iterations=1000 — CWE-916 (insufficient work factor)
        """
        shared = _PIPELINE_ECDH_KEY.exchange(ec.ECDH(), peer_public_key)
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=_KDF_SALT,                        # QSE: static salt
            iterations=1000,                       # QSE: too few iterations
            backend=default_backend(),
        )
        return kdf.derive(shared)

    def write(self, record: PipelineRecord) -> bool:
        """
        Writes a PipelineRecord to the watsonx.data ingest endpoint.
        In production this opens an HTTPS connection using the session key
        derived above; here the write is simulated.
        """
        payload = record.to_dict()
        print(f"[WXDATA] Ingesting record — keys: {list(payload.keys())}")
        return True
