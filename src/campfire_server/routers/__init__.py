"""Phase 1 REST API routers."""

from campfire_server.routers import auth, avatars, channels, invites, keys, messages

__all__ = [
    "auth",
    "avatars",
    "channels",
    "invites",
    "keys",
    "messages",
]
