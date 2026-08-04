import time
import threading
import unittest
from unittest.mock import MagicMock, patch
from rate_limiter import (
    RateLimiter, Tier, TierConfig, RateLimitResult,
    InMemoryBackend, RedisBackend, DEFAULT_TIER_CONFIGS,
)


class TestInMemoryBackend(unittest.TestCase):
    def test_increment_within_window(self):
        b = InMemoryBackend()
        self.assertEqual(b.increment("k", 10), 1)
        self.assertEqual(b.increment("k", 10), 2)

    def test_prune_expired_entries(self):
        b = InMemoryBackend()
        with patch("rate_limiter.time") as mock_time:
            mock_time.time.return_value = 100.0
            b.increment("k", 5)
            mock_time.time.return_value = 103.0
            b.increment("k", 5)
            mock_time.time.return_value = 106.0
            self.assertEqual(b.increment("k", 5), 1)

    def test_reset(self):
        b = InMemoryBackend()
        b.increment("k", 60)
        b.reset("k")
        self.assertEqual(b.get_count("k"), 0)

    def test_thread_safety(self):
        b = InMemoryBackend()
        errors = []

        def worker():
            try:
                for _ in range(500):
                    b.increment("k", 60)
            except Exception as e:
                errors.append(e)

        threads = [threading.Thread(target=worker) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(len(errors), 0)
        self.assertEqual(b.get_count("k"), 4000)


class TestRedisBackend(unittest.TestCase):
    def test_increment_and_count(self):
        redis = MagicMock()
        pipe = MagicMock()
        redis.pipeline.return_value = pipe
        pipe.zremrangebyscore.return_value = pipe
        pipe.zadd.return_value = pipe
        pipe.zcard.return_value = pipe
        pipe.expire.return_value = pipe
        pipe.execute.return_value = [0, 1, 1, True]
        b = RedisBackend(redis)
        self.assertEqual(b.increment("k", 60), 1)

    def test_reset(self):
        redis = MagicMock()
        b = RedisBackend(redis)
        b.reset("k")
        redis.delete.assert_called_once_with("rl:k")

    def test_custom_prefix(self):
        redis = MagicMock()
        b = RedisBackend(redis, key_prefix="custom:")
        b.reset("k")
        redis.delete.assert_called_once_with("custom:k")


class TestRateLimiter(unittest.TestCase):
    def test_allows_within_limit(self):
        rl = RateLimiter()
        cfg = TierConfig(limit=5, window=60)
        rl.configure_tier(Tier.FREE, cfg)
        for i in range(5):
            r = rl.check(key="user1", tier=Tier.FREE)
            self.assertTrue(r.allowed)
        self.assertEqual(r.remaining, 0)

    def test_blocks_over_limit(self):
        rl = RateLimiter()
        rl.configure_tier(Tier.FREE, TierConfig(limit=3, window=60))
        for _ in range(3):
            rl.check(key="u", tier=Tier.FREE)
        r = rl.check(key="u", tier=Tier.FREE)
        self.assertFalse(r.allowed)
        self.assertGreater(r.retry_after, 0)

    def test_per_key_isolation(self):
        rl = RateLimiter()
        rl.configure_tier(Tier.FREE, TierConfig(limit=2, window=60))
        r1 = rl.check(key="a", tier=Tier.FREE)
        r2 = rl.check(key="b", tier=Tier.FREE)
        self.assertTrue(r1.allowed)
        self.assertTrue(r2.allowed)

    def test_tier_configs(self):
        rl = RateLimiter(tier_configs=DEFAULT_TIER_CONFIGS)
        r_free = rl.check(key="k", tier=Tier.FREE)
        r_premium = rl.check(key="k2", tier=Tier.PREMIUM)
        self.assertEqual(r_free.limit, 60)
        self.assertEqual(r_premium.limit, 1000)

    def test_key_override(self):
        rl = RateLimiter()
        rl.configure_tier(Tier.FREE, TierConfig(limit=5, window=60))
        rl.set_override("vip", limit=100, window=60)
        r = rl.check(key="vip", tier=Tier.FREE)
        self.assertEqual(r.limit, 100)

    def test_remove_override(self):
        rl = RateLimiter()
        rl.configure_tier(Tier.FREE, TierConfig(limit=5, window=60))
        rl.set_override("vip", limit=100, window=60)
        rl.remove_override("vip")
        r = rl.check(key="vip", tier=Tier.FREE)
        self.assertEqual(r.limit, 5)

    def test_custom_key_resolver(self):
        resolver = lambda ctx: ctx.get("api_key", "anon")
        rl = RateLimiter(key_resolver=resolver)
        rl.configure_tier(Tier.STANDARD, TierConfig(limit=10, window=60))
        r = rl.check(context={"api_key": "abc123"}, tier=Tier.STANDARD)
        self.assertTrue(r.allowed)

    def test_on_limited_callback(self):
        cb = MagicMock()
        rl = RateLimiter(on_limited=cb)
        rl.configure_tier(Tier.FREE, TierConfig(limit=1, window=60))
        rl.check(key="u", tier=Tier.FREE)
        rl.check(key="u", tier=Tier.FREE)
        self.assertTrue(cb.called)
        cb.assert_called_once()
        args = cb.call_args[0]
        self.assertEqual(args[0], "u")
        self.assertFalse(args[1].allowed)

    def test_reset_key(self):
        rl = RateLimiter()
        rl.configure_tier(Tier.FREE, TierConfig(limit=1, window=60))
        rl.check(key="u", tier=Tier.FREE)
        r = rl.check(key="u", tier=Tier.FREE)
        self.assertFalse(r.allowed)
        rl.reset("u")
        r = rl.check(key="u", tier=Tier.FREE)
        self.assertTrue(r.allowed)

    def test_gateway_middleware_allowed(self):
        rl = RateLimiter()
        rl.configure_tier(Tier.FREE, TierConfig(limit=100, window=60))
        mw = rl.gateway_middleware(tier=Tier.FREE)
        environ = {"REMOTE_ADDR": "1.2.3.4"}
        result = mw(environ, lambda s, h: None)
        self.assertIsNone(result)

    def test_gateway_middleware_blocked(self):
        rl = RateLimiter()
        rl.configure_tier(Tier.FREE, TierConfig(limit=1, window=60))
        mw = rl.gateway_middleware(tier=Tier.FREE)
        environ = {"REMOTE_ADDR": "1.2.3.4"}
        mw(environ, lambda s, h: None)
        result = mw(environ, lambda s, h: None)
        self.assertEqual(result, [b"Rate limit exceeded"])

    def test_result_fields(self):
        rl = RateLimiter()
        rl.configure_tier(Tier.STANDARD, TierConfig(limit=10, window=30))
        r = rl.check(key="k", tier=Tier.STANDARD)
        self.assertTrue(r.allowed)
        self.assertEqual(r.limit, 10)
        self.assertEqual(r.remaining, 9)
        self.assertEqual(r.current, 1)
        self.assertEqual(r.retry_after, 0.0)


if __name__ == "__main__":
    unittest.main()