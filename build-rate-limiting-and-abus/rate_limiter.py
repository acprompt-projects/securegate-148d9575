import time
import threading
from typing import Optional, Callable, Dict, Any, List
from dataclasses import dataclass, field
from enum import Enum


class StorageBackend:
    """Abstract storage backend interface."""

    def increment(self, key: str, window: float) -> int:
        raise NotImplementedError

    def get_count(self, key: str) -> int:
        raise NotImplementedError

    def reset(self, key: str) -> None:
        raise NotImplementedError

    def get_timestamps(self, key: str) -> List[float]:
        raise NotImplementedError


class InMemoryBackend(StorageBackend):
    """Thread-safe in-memory sliding window storage."""

    def __init__(self):
        self._data: Dict[str, List[float]] = {}
        self._lock = threading.Lock()

    def _prune(self, key: str, window: float) -> None:
        cutoff = time.time() - window
        self._data[key] = [t for t in self._data.get(key, []) if t > cutoff]

    def increment(self, key: str, window: float) -> int:
        now = time.time()
        with self._lock:
            self._prune(key, window)
            timestamps = self._data.setdefault(key, [])
            timestamps.append(now)
            return len(timestamps)

    def get_count(self, key: str) -> int:
        with self._lock:
            return len(self._data.get(key, []))

    def reset(self, key: str) -> None:
        with self._lock:
            self._data.pop(key, None)

    def get_timestamps(self, key: str) -> List[float]:
        with self._lock:
            return list(self._data.get(key, []))


class RedisBackend(StorageBackend):
    """Redis-backed sliding window storage using sorted sets."""

    def __init__(self, redis_client, key_prefix: str = "rl:"):
        self._redis = redis_client
        self._prefix = key_prefix

    def _key(self, key: str) -> str:
        return f"{self._prefix}{key}"

    def increment(self, key: str, window: float) -> int:
        now = time.time()
        rkey = self._key(key)
        pipe = self._redis.pipeline()
        pipe.zremrangebyscore(rkey, 0, now - window)
        pipe.zadd(rkey, {str(now): now})
        pipe.zcard(rkey)
        pipe.expire(rkey, int(window) + 1)
        results = pipe.execute()
        return results[2]

    def get_count(self, key: str) -> int:
        return self._redis.zcard(self._key(key))

    def reset(self, key: str) -> None:
        self._redis.delete(self._key(key))

    def get_timestamps(self, key: str) -> List[float]:
        members = self._redis.zrange(self._key(key), 0, -1)
        return [float(m) for m in members]


class Tier(Enum):
    FREE = "free"
    STANDARD = "standard"
    PREMIUM = "premium"
    INTERNAL = "internal"


@dataclass
class TierConfig:
    limit: int
    window: float  # seconds


DEFAULT_TIER_CONFIGS: Dict[Tier, TierConfig] = {
    Tier.FREE: TierConfig(limit=60, window=60),
    Tier.STANDARD: TierConfig(limit=300, window=60),
    Tier.PREMIUM: TierConfig(limit=1000, window=60),
    Tier.INTERNAL: TierConfig(limit=5000, window=60),
}


@dataclass
class RateLimitResult:
    allowed: bool
    limit: int
    remaining: int
    retry_after: float
    current: int


class RateLimiter:
    """Sliding-window rate limiter with per-key limits and tier support."""

    def __init__(
        self,
        backend: Optional[StorageBackend] = None,
        tier_configs: Optional[Dict[Tier, TierConfig]] = None,
        key_resolver: Optional[Callable[[Dict[str, Any]], str]] = None,
        on_limited: Optional[Callable[[str, RateLimitResult], None]] = None,
    ):
        self._backend = backend or InMemoryBackend()
        self._tier_configs = tier_configs or dict(DEFAULT_TIER_CONFIGS)
        self._key_resolver = key_resolver or (lambda ctx: ctx.get("ip", "anonymous"))
        self._on_limited = on_limited
        self._overrides: Dict[str, TierConfig] = {}

    def configure_tier(self, tier: Tier, config: TierConfig) -> None:
        self._tier_configs[tier] = config

    def set_override(self, key: str, limit: int, window: float) -> None:
        self._overrides[key] = TierConfig(limit=limit, window=window)

    def remove_override(self, key: str) -> None:
        self._overrides.pop(key, None)

    def _resolve_config(self, key: str, tier: Tier) -> TierConfig:
        if key in self._overrides:
            return self._overrides[key]
        return self._tier_configs.get(tier, DEFAULT_TIER_CONFIGS[Tier.FREE])

    def check(
        self,
        key: Optional[str] = None,
        tier: Tier = Tier.FREE,
        context: Optional[Dict[str, Any]] = None,
    ) -> RateLimitResult:
        resolved_key = key or self._key_resolver(context or {})
        config = self._resolve_config(resolved_key, tier)
        count = self._backend.increment(resolved_key, config.window)
        remaining = max(0, config.limit - count)
        retry_after = max(0.0, config.window) if count > config.limit else 0.0
        allowed = count <= config.limit
        result = RateLimitResult(
            allowed=allowed,
            limit=config.limit,
            remaining=remaining,
            retry_after=retry_after,
            current=count,
        )
        if not allowed and self._on_limited:
            self._on_limited(resolved_key, result)
        return result

    def reset(self, key: str) -> None:
        self._backend.reset(key)

    def gateway_middleware(self, tier: Tier = Tier.FREE):
        """Returns a WSGI-style middleware callable for gateway integration."""

        def middleware(environ: Dict, start_response: Callable):
            ctx = {
                "ip": environ.get("HTTP_X_FORWARDED_FOR", environ.get("REMOTE_ADDR", "")),
                "user": environ.get("HTTP_X_USER_ID", ""),
                "path": environ.get("PATH_INFO", "/"),
            }
            result = self.check(context=ctx, tier=tier)
            headers = [
                ("X-RateLimit-Limit", str(result.limit)),
                ("X-RateLimit-Remaining", str(result.remaining)),
                ("X-RateLimit-Retry-After", str(int(result.retry_after))),
            ]
            if not result.allowed:
                start_response("429 Too Many Requests", headers + [("Content-Type", "text/plain")])
                return [b"Rate limit exceeded"]
            return None  # passthrough; gateway chains next handler

        return middleware