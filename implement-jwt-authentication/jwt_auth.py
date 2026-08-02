===
import jwt
import time
import uuid
import hashlib
from typing import Optional, Dict, Any, Tuple
from dataclasses import dataclass, field
from enum import Enum


class Role(Enum):
    ADMIN = "admin"
    EDITOR = "editor"
    VIEWER = "viewer"
    SERVICE = "service"


@dataclass
class TokenPair:
    access_token: str
    refresh_token: str
    access_expires_at: int
    refresh_expires_at: int


@dataclass
class JWTConfig:
    issuer: str = "securegate"
    secret_key: str = "change-me-in-production"
    algorithm: str = "HS256"
    access_ttl_seconds: int = 900        # 15 min
    refresh_ttl_seconds: int = 604800    # 7 days
    clock_skew_seconds: int = 5


class TokenRevocationStore:
    """In-memory revocation store. Replace with Redis/DB in production."""

    def __init__(self) -> None:
        self._revoked_jtis: Dict[str, int] = {}   # jti -> expiry
        self._revoked_families: Dict[str, int] = {}  # family -> expiry

    def revoke_token(self, jti: str, exp: int) -> None:
        self._revoked_jtis[jti] = exp

    def revoke_family(self, family: str, exp: int) -> None:
        self._revoked_families[family] = exp

    def is_revoked(self, jti: str, family: str) -> bool:
        now = int(time.time())
        self._cleanup(now)
        if jti in self._revoked_jtis:
            return True
        if family in self._revoked_families:
            return True
        return False

    def _cleanup(self, now: int) -> None:
        self._revoked_jtis = {k: v for k, v in self._revoked_jtis.items() if v > now}
        self._revoked_families = {k: v for k, v in self._revoked_families.items() if v > now}


class JWTAuth:
    def __init__(self, config: Optional[JWTConfig] = None,
                 revocation_store: Optional[TokenRevocationStore] = None) -> None:
        self._config = config or JWTConfig()
        self._revocation_store = revocation_store or TokenRevocationStore()

    def issue_token_pair(self, subject: str, roles: list[Role],
                         claims: Optional[Dict[str, Any]] = None) -> TokenPair:
        now = int(time.time())
        family = uuid.uuid4().hex
        access_jti = uuid.uuid4().hex
        refresh_jti = uuid.uuid4().hex

        base_claims: Dict[str, Any] = {
            "sub": subject,
            "iss": self._config.issuer,
            "roles": [r.value for r in roles],
            "family": family,
        }
        if claims:
            base_claims.update(claims)

        access_expires = now + self._config.access_ttl_seconds
        access_payload = {**base_claims, "jti": access_jti, "iat": now,
                          "exp": access_expires, "type": "access"}
        access_token = jwt.encode(access_payload, self._config.secret_key,
                                  algorithm=self._config.algorithm)

        refresh_expires = now + self._config.refresh_ttl_seconds
        refresh_payload = {**base_claims, "jti": refresh_jti, "iat": now,
                           "exp": refresh_expires, "type": "refresh"}
        refresh_token = jwt.encode(refresh_payload, self._config.secret_key,
                                   algorithm=self._config.algorithm)

        return TokenPair(
            access_token=access_token,
            refresh_token=refresh_token,
            access_expires_at=access_expires,
            refresh_expires_at=refresh_expires,
        )

    def validate_access_token(self, token: str) -> Dict[str, Any]:
        payload = self._decode(token)
        if payload.get("type") != "access":
            raise jwt.InvalidTokenError("Not an access token")
        jti = payload.get("jti", "")
        family = payload.get("family", "")
        if self._revocation_store.is_revoked(jti, family):
            raise jwt.InvalidTokenError("Token has been revoked")
        return payload

    def refresh_token_pair(self, refresh_token: str,
                           new_roles: Optional[list[Role]] = None,
                           extra_claims: Optional[Dict[str, Any]] = None) -> TokenPair:
        payload = self._decode(refresh_token)
        if payload.get("type") != "refresh":
            raise jwt.InvalidTokenError("Not a refresh token")

        jti = payload.get("jti", "")
        family = payload.get("family", "")
        if self._revocation_store.is_revoked(jti, family):
            # Reuse detected: revoke entire family
            self._revocation_store.revoke_family(
                family, payload.get("exp", int(time.time())))
            raise jwt.InvalidTokenError("Refresh token reuse detected; family revoked")

        # Revoke the old refresh token
        self._revocation_store.revoke_token(jti, payload["exp"])

        subject = payload["sub"]
        roles = new_roles if new_roles else [Role(r) for r in payload.get("roles", [])]
        new_claims: Dict[str, Any] = {"family": family}
        # Carry over any non-standard claims
        for k, v in payload.items():
            if k not in ("sub", "iss", "roles", "family", "jti", "iat", "exp", "type"):
                new_claims[k] = v
        if extra_claims:
            new_claims.update(extra_claims)

        return self.issue_token_pair(subject, roles, new_claims)

    def revoke_access_token(self, token: str) -> None:
        payload = self._decode(token)
        self._revocation_store.revoke_token(payload["jti"], payload["exp"])

    def revoke_refresh_token(self, token: str) -> None:
        payload = self._decode(token)
        jti = payload.get("jti", "")
        family = payload.get("family", "")
        self._revocation_store.revoke_token(jti, payload["exp"])
        self._revocation_store.revoke_family(
            family, payload.get("exp", int(time.time())))

    def _decode(self, token: str) -> Dict[str, Any]:
        return jwt.decode(
            token,
            self._config.secret_key,
            algorithms=[self._config.algorithm],
            issuer=self._config.issuer,
            options={
                "require": ["exp", "iat", "sub", "iss", "jti", "type"],
                "leeway": self._config.clock_skew_seconds,
            },
        )