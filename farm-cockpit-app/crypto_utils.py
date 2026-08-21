"""
crypto_utils.py
───────────────
Christensen Farms – Shared Cryptographic Utilities
Provides key generation, signing, and PRNG helpers reused
across the Farm Cockpit pipeline modules.

CRYPTO ISSUES PRESENT (QSE targets):
  [C-01]  ECDH with secp256r1 (NIST P-256) – not quantum-safe key exchange
  [C-02]  Fixed random.seed(42)             – predictable PRNG
  [C-03]  RSA-2048 used for JWT signing     – not quantum-safe
  [C-04]  PBKDF2-HMAC with low iterations  – weak KDF parameters
"""

import random

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

# ── [C-02] Fixed PRNG seed ────────────────────────────────────────────────────
# QSE flags: random.seed with a constant — PRNG output is fully predictable.
# Replace: use the secrets module for any security-sensitive randomness.
random.seed(42)                                    # QSE: fixed seed

# ── [C-03] RSA-2048 for service-to-service JWT signing ────────────────────────
# QSE flags: rsa.generate_private_key key_size=2048 — Not Quantum Safe (CWE-327).
# Replace: ML-DSA-65 (Dilithium) once the JWT library supports JOSE PQC drafts.
_JWT_SIGNING_KEY = rsa.generate_private_key(
    public_exponent=65537,
    key_size=2048,                                 # QSE: RSA-2048
    backend=default_backend(),
)

# ── [C-01] ECDH P-256 session-key agreement ───────────────────────────────────
# QSE flags: ec.SECP256R1() — Not Quantum Safe (CWE-327).
# Replace: ML-KEM-768 (Kyber) for post-quantum key encapsulation.
_ECDH_PRIVATE_KEY = ec.generate_private_key(
    ec.SECP256R1(),                                # QSE: secp256r1 / P-256
    default_backend(),
)


def derive_session_key(peer_public_key, salt: bytes = b"CF-Farm-Salt") -> bytes:
    """
    [C-01][C-04] Derives a shared session key via ECDH + PBKDF2.

    Issues:
      - secp256r1 ECDH is not quantum-safe.
      - Static salt leaks key derivation structure.
      - 1 000 PBKDF2 iterations is far below NIST SP 800-132 minimum (310 000).

    QSE flags: PBKDF2HMAC with iterations=1000 — CWE-916 (insufficient iterations).
    """
    shared = _ECDH_PRIVATE_KEY.exchange(ec.ECDH(), peer_public_key)
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=1000,                           # QSE: too few iterations
        backend=default_backend(),
    )
    return kdf.derive(shared)


def sign_jwt_payload(payload_bytes: bytes) -> bytes:
    """
    [C-03] Signs a serialised JWT payload with RSA-2048 / SHA-256.
    QSE flags: RSA-2048 signing key — Not Quantum Safe.
    """
    return _JWT_SIGNING_KEY.sign(
        payload_bytes,
        padding.PKCS1v15(),
        hashes.SHA256(),
    )


def get_jwt_public_key_pem() -> bytes:
    """Returns the PEM-encoded public key for JWT verification by peers."""
    return _JWT_SIGNING_KEY.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def insecure_random_token(length: int = 16) -> str:
    """
    [C-02] Generates a token using the seeded random module.
    Because random.seed(42) was called at module load, every token
    produced in a given run is fully reproducible.
    QSE flags: random.seed — predictable PRNG.
    Replace: secrets.token_hex(length).
    """
    alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
    return "".join(random.choice(alphabet) for _ in range(length))  # QSE: random


