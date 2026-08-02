===
import time
import pytest
import jwt as pyjwt
from jwt_auth import JWTAuth, JWTConfig, Role, TokenRevocationStore


@pytest.fixture
def auth():
    config = JWTConfig(secret_key="test-secret-key-12345", access_ttl_seconds=2,
                       refresh_ttl_seconds=10, clock_skew_seconds=0)
    return JWTAuth(config=config)


@pytest.fixture
def store():
    return TokenRevocationStore()


class TestTokenIssuance:
    def test_issue_token_pair_returns_valid_structure(self, auth):
        pair = auth.issue_token_pair("user-1", [Role.VIEWER])
        assert pair.access_token
        assert pair.refresh_token
        assert pair.access_expires_at > int(time.time())
        assert pair.refresh_expires_at > pair.access_expires_at

    def test_access_token_contains_required_claims(self, auth):
        pair = auth.issue_token_pair("user-1", [Role.ADMIN, Role.EDITOR])
        payload = auth.validate_access_token(pair.access_token)
        assert payload["sub"] == "user-1"
        assert payload["iss"] == "securegate"
        assert payload["type"] == "access"
        assert "admin" in payload["roles"]
        assert "editor" in payload["roles"]
        assert "jti" in payload
        assert "family" in payload

    def test_custom_claims_propagated(self, auth):
        pair = auth.issue_token_pair("user-1", [Role.VIEWER],
                                     claims={"service": "metrics-ingest"})
        payload = auth.validate_access_token(pair.access_token)
        assert payload["service"] == "metrics-ingest"


class TestTokenValidation:
    def test_valid_access_token_succeeds(self, auth):
        pair = auth.issue_token_pair("user-1", [Role.VIEWER])
        payload = auth.validate_access_token(pair.access_token)
        assert payload["sub"] == "user-1"

    def test_expired_token_fails(self, auth):
        pair = auth.issue_token_pair("user-1", [Role.VIEWER])
        time.sleep(3)  # access_ttl is 2s
        with pytest.raises(pyjwt.ExpiredSignatureError):
            auth.validate_access_token(pair.access_token)

    def test_refresh_token_rejected_as_access(self, auth):
        pair = auth.issue_token_pair("user-1", [Role.VIEWER])
        with pytest.raises(pyjwt.InvalidTokenError, match="Not an access token"):
            auth.validate_access_token(pair.refresh_token)

    def test_tampered_token_fails(self, auth):
        pair = auth.issue_token_pair("user-1", [Role.VIEWER])
        tampered = pair.access_token[:-5] + "XXXXX"
        with pytest.raises(pyjwt.InvalidSignatureError):
            auth.validate_access_token(tampered)

    def test_wrong_issuer_fails(self):
        config = JWTConfig(secret_key="key", issuer="wrong-issuer")
        auth = JWTAuth(config=config)
        pair = auth.issue_token_pair("u", [Role.VIEWER])
        config2 = JWTConfig(secret_key="key", issuer="securegate")
        auth2 = JWTAuth(config=config2)
        with pytest.raises(pyjwt.InvalidIssuerError):
            auth2.validate_access_token(pair.access_token)


class TestRefreshRotation:
    def test_refresh_issues_new_pair(self, auth):
        pair = auth.issue_token_pair("user-1", [Role.VIEWER])
        new_pair = auth.refresh_token_pair(pair.refresh_token)
        assert new_pair.access_token != pair.access_token
        assert new_pair.refresh_token != pair.refresh_token
        payload = auth.validate_access_token(new_pair.access_token)
        assert payload["sub"] == "user-1"

    def test_old_refresh_token_is_revoked(self, auth):
        pair = auth.issue_token_pair("user-1", [Role.VIEWER])
        auth.refresh_token_pair(pair.refresh_token)
        with pytest.raises(pyjwt.InvalidTokenError, match="reuse detected"):
            auth.refresh_token_pair(pair.refresh_token)

    def test_reuse_detection_revokes_entire_family(self, auth):
        pair = auth.issue_token_pair("user-1", [Role.VIEWER])
        new_pair = auth.refresh_token_pair(pair.refresh_token)
        # Trying the old token again should revoke the family
        with pytest.raises(pyjwt.InvalidTokenError, match="reuse detected"):
            auth.refresh_token_pair(pair.refresh_token)
        # Now even the new refresh token should be unusable
        with pytest.raises(pyjwt.InvalidTokenError, match="revoked"):
            auth.refresh_token_pair(new_pair.refresh_token)

    def test_refresh_with_role_upgrade(self, auth):
        pair = auth.issue_token_pair("user-1", [Role.VIEWER])
        new_pair = auth.refresh_token_pair(pair.refresh_token, new_roles=[Role.ADMIN])
        payload = auth.validate_access_token(new_pair.access_token)
        assert payload["roles"] == ["admin"]

    def test_refresh_preserves_custom_claims(self, auth):
        pair = auth.issue_token_pair("user-1", [Role.VIEWER],
                                     claims={"service": "pulsealert"})
        new_pair = auth.refresh_token_pair(pair.refresh_token)
        payload = auth.validate_access_token(new_pair.access_token)
        assert payload["service"] == "pulsealert"


class TestRevocation:
    def test_revoke_access_token(self, auth):
        pair = auth.issue_token_pair("user-1", [Role.VIEWER])
        auth.revoke_access_token(pair.access_token)
        with pytest.raises(pyjwt.InvalidTokenError, match="revoked"):
            auth.validate_access_token(pair.access_token)

    def test_revoke_refresh_token_kills_family(self, auth):
        pair = auth.issue_token_pair("user-1", [Role.VIEWER])
        auth.revoke_refresh_token(pair.refresh_token)
        with pytest.raises(pyjwt.InvalidTokenError, match="revoked"):
            auth.refresh_token_pair(pair.refresh_token)
        # Access token from same family should also be revoked
        with pytest.raises(pyjwt.InvalidTokenError, match="revoked"):
            auth.validate_access_token(pair.access_token)

    def test_independent_stores(self):
        store = TokenRevocationStore()
        auth1 = JWTAuth(config=JWTConfig(secret_key="k1"), revocation_store=store)
        auth2 = JWTAuth(config=JWTConfig(secret_key="k2"), revocation_store=store)
        pair1 = auth1.issue_token_pair("u1", [Role.VIEWER])
        pair2 = auth2.issue_token_pair("u2", [Role.EDITOR])
        auth1.revoke_access_token(pair1.access_token)
        # pair2 should still be valid
        payload = auth2.validate_access_token(pair2.access_token)
        assert payload["sub"] == "u2"


class TestRevocationStoreCleanup:
    def test_expired_revocations_are_cleaned(self, store):
        past = int(time.time()) - 10
        store.revoke_token("jti-old", past)
        assert not store.is_revoked("jti-old", "family-x")

    def test_active_revocations_persist(self, store):
        future = int(time.time()) + 3600
        store.revoke_token("jti-active", future)
        assert store.is_revoked("jti-active", "family-x")