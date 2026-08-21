"""
tls_config.py
─────────────
Christensen Farms – TLS/SSL Context Factories
Centralises SSL context creation for all outbound connections
in the Farm Cockpit application.

CRYPTO ISSUES PRESENT (QSE targets):
  [T-01]  ssl.PROTOCOL_TLSv1   – TLS 1.0 context for ERP integration gateway
  [T-02]  ssl.PROTOCOL_TLSv1_2 – TLS 1.2 context for MQTT broker (not TLS 1.3)
  [T-03]  CERT_NONE / no hostname check on legacy endpoints
  [T-04]  Hardcoded cipher string includes RC4 and 3DES suites
"""

import ssl

# ── Cipher strings ────────────────────────────────────────────────────────────
# [T-04] Legacy cipher list used by the ERP integration gateway client.
#        Includes RC4-SHA and DES-CBC3-SHA (both broken).
#        QSE/GCM flags these on the wire; QSE flags this string in source.
_LEGACY_ERP_CIPHERS = (
    "ECDHE-RSA-AES256-GCM-SHA384:"
    "AES128-SHA:"
    "RC4-SHA:"                     # QSE: RC4 — broken stream cipher
    "DES-CBC3-SHA"                 # QSE: 3DES — deprecated cipher
)

# ── [T-01] ERP Integration Gateway context (TLS 1.0) ─────────────────────────
def erp_gateway_ssl_context() -> ssl.SSLContext:
    """
    Returns an SSLContext configured for the legacy Oracle ERP integration
    gateway that only supports TLS 1.0 and the cipher suite above.

    QSE flags:
      - ssl.PROTOCOL_TLSv1  — CWE-327 (deprecated TLS version)
      - CERT_NONE           — certificate verification disabled
      - RC4-SHA / DES-CBC3-SHA in cipher string

    GCM will also surface this as a live-connection policy violation
    (Track A alert in Scene 2).

    Remediation: upgrade gateway to TLS 1.3; use ssl.create_default_context().
    """
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)       # QSE: TLS 1.0
    ctx.verify_mode   = ssl.CERT_NONE              # QSE: no cert check
    ctx.check_hostname = False
    ctx.set_ciphers(_LEGACY_ERP_CIPHERS)           # QSE: RC4 + 3DES in list
    return ctx


# ── [T-02] MQTT Broker context (TLS 1.2) ─────────────────────────────────────
def mqtt_broker_ssl_context(cafile: str = "/etc/cf/certs/iot-ca.pem") -> ssl.SSLContext:
    """
    Returns an SSLContext for the MQTT broker connection.
    Uses TLS 1.2 (not 1.3) and ECDHE-RSA-AES128-GCM-SHA256 —
    matching what Qualys detected on the IoT sensor network.

    QSE flags: ssl.PROTOCOL_TLSv1_2 — should be TLS 1.3 minimum.
    QSR will intercept these connections and negotiate TLS 1.3 upstream
    (Scene 4 proxy story).
    """
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1_2)     # QSE: TLS 1.2 (not 1.3)
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.check_hostname = True
    try:
        ctx.load_verify_locations(cafile=cafile)
    except (FileNotFoundError, ssl.SSLError):
        pass                                        # tolerated in demo/dev env
    ctx.set_ciphers("ECDHE-RSA-AES128-GCM-SHA256") # quantum-strength = LOW
    return ctx


# ── [T-03] watsonx.data sink context ─────────────────────────────────────────
def watsonx_ssl_context() -> ssl.SSLContext:
    """
    Returns an SSLContext for the watsonx.data ingest endpoint.
    Cert verification is disabled for the dev/staging environment.
    QSE flags: CERT_NONE — should never be used in production.
    """
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.verify_mode   = ssl.CERT_NONE              # QSE: no cert check (dev)
    ctx.check_hostname = False
    return ctx


# ── Context registry ─────────────────────────────────────────────────────────
_CONTEXT_MAP = {
    "erp_gateway": erp_gateway_ssl_context,
    "mqtt_broker": mqtt_broker_ssl_context,
    "watsonx":     watsonx_ssl_context,
}


def get_ssl_context(endpoint: str) -> ssl.SSLContext:
    """Returns the SSL context for the named endpoint."""
    factory = _CONTEXT_MAP.get(endpoint)
    if factory is None:
        raise ValueError(f"Unknown endpoint key: {endpoint!r}")
    return factory()
