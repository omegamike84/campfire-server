"""Pluggable multi-worker horizontal scale backends (memory, postgres, redis)."""

from campfire_server.scale.leader import (
    InMemoryLeaderElection,
    LeaderElectionBackend,
    PostgresLeaderElection,
    RedisLeaderElection,
)
from campfire_server.scale.rate_limit_backend import PostgresRateLimiter, RedisRateLimiter
from campfire_server.scale.room_backend import (
    InMemoryRoomBackend,
    PostgresRoomBackend,
    RedisRoomBackend,
    RoomStateBackend,
)
from campfire_server.scale.ws_fanout import (
    NOTIFY_OVERFLOW_THRESHOLD_BYTES,
    InMemoryBus,
    InMemoryWsFanout,
    PostgresWsFanout,
    RedisWsFanout,
    WsFanoutBackend,
)

__all__ = [
    "NOTIFY_OVERFLOW_THRESHOLD_BYTES",
    "InMemoryBus",
    "InMemoryLeaderElection",
    "InMemoryRoomBackend",
    "InMemoryWsFanout",
    "LeaderElectionBackend",
    "PostgresLeaderElection",
    "PostgresRateLimiter",
    "PostgresRoomBackend",
    "PostgresWsFanout",
    "RedisLeaderElection",
    "RedisRateLimiter",
    "RedisRoomBackend",
    "RedisWsFanout",
    "RoomStateBackend",
    "WsFanoutBackend",
]
