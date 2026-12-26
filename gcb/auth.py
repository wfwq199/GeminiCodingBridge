"""Verify access tokens over RFC 7662 with the configured authorization server."""

import json
import logging
import re
import time
from urllib.parse import quote_plus

import anyio
import httpx
from mcp.server.auth.provider import AccessToken

from .config import MAX_TOKEN_LIFETIME

TOKEN = re.compile(r"[A-Za-z0-9._~+/-]+=*", re.ASCII)
MAX_TOKEN_BYTES = 8192
MAX_RESPONSE_BYTES = 32768
MAX_IN_FLIGHT = 12
WARNING_INTERVAL_SECONDS = 60
logger = logging.getLogger(__name__)


class IntrospectionUnavailable(Exception):
    """The provider could not verify this request. No authorization was granted."""


class IntrospectionVerifier:
    def __init__(self, settings, secret, *, transport=None):
        if not isinstance(secret, str) or not secret.strip() or len(secret) > 4096:
            raise ValueError("A nonempty OAuth introspection secret is required")
        self.settings = settings
        self.credentials = httpx.BasicAuth(quote_plus(settings.introspection_client_id), quote_plus(secret))
        self.http = httpx.AsyncClient(
            transport=transport, trust_env=False, follow_redirects=False,
            timeout=httpx.Timeout(3.0), limits=httpx.Limits(max_connections=MAX_IN_FLIGHT, max_keepalive_connections=4),
        )
        self.slots = anyio.CapacityLimiter(MAX_IN_FLIGHT)
        self._next_saturation_warning = 0.0
        self._next_provider_warning = 0.0

    def _provider_failure(self):
        now = time.monotonic()
        if now >= self._next_provider_warning:
            self._next_provider_warning = now + WARNING_INTERVAL_SECONDS
            logger.warning("OAuth token introspection failed")
        return IntrospectionUnavailable()

    async def verify_token(self, token):
        # The MCP verifier interface accepts an access token or None.
        try:
            return await self.introspect(token)
        except IntrospectionUnavailable:
            return None

    async def introspect(self, token):
        if len(token) > MAX_TOKEN_BYTES or not TOKEN.fullmatch(token):
            return None
        try:
            self.slots.acquire_nowait()
        except anyio.WouldBlock:
            now = time.monotonic()
            if now >= self._next_saturation_warning:
                self._next_saturation_warning = now + WARNING_INTERVAL_SECONDS
                logger.warning("OAuth token introspection capacity exhausted")
            raise IntrospectionUnavailable from None
        try:
            with anyio.fail_after(4):
                async with self.http.stream(
                    "POST", self.settings.introspection_url, auth=self.credentials,
                    headers={"accept": "application/json", "accept-encoding": "identity"},
                    data={"token": token, "token_type_hint": "access_token"},
                ) as response:
                    if (response.status_code != 200 or response.headers.get("content-encoding", "identity").lower()
                            != "identity"):
                        raise self._provider_failure()
                    buffer = bytearray()
                    async for chunk in response.aiter_raw(chunk_size=4096):
                        if len(buffer) + len(chunk) > MAX_RESPONSE_BYTES:
                            raise self._provider_failure()
                        buffer.extend(chunk)
            result = json.loads(buffer)
            return self.check_claims(token, result)
        except (httpx.HTTPError, httpx.StreamError, TimeoutError, ValueError, RecursionError):
            raise self._provider_failure() from None
        finally:
            self.slots.release()

    def check_claims(self, token, claims):
        if not isinstance(claims, dict) or type(claims.get("active")) is not bool:
            raise self._provider_failure()
        if not claims["active"]:
            return None
        expected = self.settings
        client_id = claims.get("client_id", claims.get("azp"))
        token_type = claims.get("token_type", claims.get("typ"))
        scope = claims.get("scope", "")
        audience = claims.get("aud")
        if isinstance(audience, str):
            audience = [audience]
        expiry = claims.get("exp")
        now = int(time.time())
        if (claims.get("iss") != expected.issuer_url or claims.get("sub") != expected.allowed_subject
                or not isinstance(client_id, str) or not client_id or len(client_id) > 256
                or ("azp" in claims and claims["azp"] != client_id)
                or not isinstance(token_type, str) or token_type.casefold() != "bearer"
                or any(str(claims[k]).casefold() != "bearer" for k in ("typ", "token_type") if k in claims)
                or not isinstance(audience, list) or not all(isinstance(item, str) for item in audience)
                or expected.resource_url not in audience
                or type(expiry) is not int or not now < expiry <= now + MAX_TOKEN_LIFETIME
                or not isinstance(scope, str)):
            return None
        if expected.allowed_client_ids and client_id not in expected.allowed_client_ids:
            return None
        for key in ("nbf", "iat"):
            if key in claims and (type(claims[key]) is not int or claims[key] > now):
                return None
        return AccessToken(token=token, client_id=client_id, scopes=scope.split(), expires_at=expiry,
                           resource=expected.resource_url, subject=expected.allowed_subject,
                           claims={"iss": expected.issuer_url})
