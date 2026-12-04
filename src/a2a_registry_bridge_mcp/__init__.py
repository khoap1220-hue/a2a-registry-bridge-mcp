"""a2a-registry-bridge-mcp — Zero-Dependency Bidirectional A2A v1.0.1 <-> MCP Bridge & Ed25519 Signer."""

from __future__ import annotations

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any

__version__ = "1.0.0"

__all__ = [
    "__version__",
    "ALLOWED_V1_AGENT_CARD_KEYS",
    "LEGACY_V03_TOP_KEYS",
    "audit_protojson_v1_keys",
    "b64url_decode",
    "b64url_encode",
    "ed25519_jwk_public",
    "ed25519_public_key",
    "ed25519_sign",
    "ed25519_verify",
    "jcs_canonicalize",
    "jcs_canonicalize_bytes",
    "sign_agent_card_ed25519",
    "verify_agent_card_jws",
]


def __getattr__(name: str) -> Any:
    if name in __all__ and name != "__version__":
        from . import ed25519_jcs as _mod

        return getattr(_mod, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
