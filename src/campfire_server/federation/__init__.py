"""Phase 8 post-quantum trusted-server federation package."""

from campfire_server.federation.crypto import (
    PASSPORT_MAX_TTL_SECONDS,
    PASSPORT_PREFIX,
    S2S_MAX_CLOCK_SKEW_SECONDS,
    make_federated_dm_id,
    make_federated_dm_pair_key,
    make_shadow_username,
    mint_guest_passport,
    sign_s2s_request,
    verify_guest_passport_token,
    verify_s2s_request,
)
from campfire_server.federation.transport import (
    FederationClientProtocol,
    FederationHttpResponse,
    FederationTransportError,
    HttpFederationClient,
)

__all__ = [
    "PASSPORT_MAX_TTL_SECONDS",
    "PASSPORT_PREFIX",
    "S2S_MAX_CLOCK_SKEW_SECONDS",
    "FederationClientProtocol",
    "FederationHttpResponse",
    "FederationTransportError",
    "HttpFederationClient",
    "make_federated_dm_id",
    "make_federated_dm_pair_key",
    "make_shadow_username",
    "mint_guest_passport",
    "sign_s2s_request",
    "verify_guest_passport_token",
    "verify_s2s_request",
]
