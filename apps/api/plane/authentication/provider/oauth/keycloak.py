# Copyright (c) 2023-present Plane Software, Inc. and contributors
# SPDX-License-Identifier: AGPL-3.0-only
# See the LICENSE file for details.

# Python imports
import logging
import os
import re
import secrets
from datetime import datetime, timedelta
from urllib.parse import urlencode, urlparse

import jwt
import pytz
import requests
from django.core.cache import cache

# Module imports
from plane.authentication.adapter.error import (
    AUTHENTICATION_ERROR_CODES,
    AuthenticationException,
)
from plane.authentication.adapter.oauth import OauthAdapter
from plane.license.utils.instance_value import get_configuration_value

logger = logging.getLogger("plane.authentication")

# Discovery documents change rarely. Cache them per issuer so every login does
# not pay for an extra round-trip to the identity provider.
DISCOVERY_CACHE_TTL_SECONDS = 60 * 60
DISCOVERY_CACHE_PREFIX = "keycloak:oidc:discovery:"

# Only asymmetric algorithms are accepted. Keycloak signs ID tokens with RS256
# by default; the others are listed for realms that use a different key type.
ALLOWED_ID_TOKEN_ALGORITHMS = frozenset(
    {
        "RS256",
        "RS384",
        "RS512",
        "PS256",
        "PS384",
        "PS512",
        "ES256",
        "ES384",
        "ES512",
        "EdDSA",
    }
)

REQUIRED_DISCOVERY_KEYS = (
    "issuer",
    "authorization_endpoint",
    "token_endpoint",
    "userinfo_endpoint",
    "jwks_uri",
)

# Realm names are interpolated into the issuer URL. Keep them to a conservative
# character set so a malformed value cannot change the URL structure.
REALM_NAME_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")

# PyJWKClient keeps the fetched key set in memory. Reusing one client per JWKS
# URI avoids a JWKS request on every login while still letting the client
# refresh the key set when it sees an unknown `kid`.
_jwk_clients: dict[str, jwt.PyJWKClient] = {}


def _cache_get(key):
    try:
        return cache.get(key)
    except Exception:
        # Authentication must keep working even if the cache backend is down.
        logger.warning("Unable to read Keycloak discovery document from cache")
        return None


def _cache_set(key, value, timeout):
    try:
        cache.set(key, value, timeout)
    except Exception:
        logger.warning("Unable to cache Keycloak discovery document")


def get_keycloak_discovery_document(issuer: str) -> dict:
    """Fetch and cache the OIDC discovery document for a Keycloak realm.

    ``issuer`` is the realm issuer, e.g.
    ``https://sso.example.com/realms/plane``.
    """
    cache_key = f"{DISCOVERY_CACHE_PREFIX}{issuer}"
    document = _cache_get(cache_key)
    if document:
        return document

    discovery_url = f"{issuer.rstrip('/')}/.well-known/openid-configuration"
    response = requests.get(discovery_url, headers={"Accept": "application/json"}, timeout=10)
    response.raise_for_status()
    document = response.json()

    if not isinstance(document, dict) or not all(document.get(key) for key in REQUIRED_DISCOVERY_KEYS):
        raise ValueError("Keycloak discovery document is missing required fields")

    # A mismatch here usually means the realm's frontend URL is not configured
    # correctly (for example, Keycloak advertises an internal hostname). The
    # issuer is also checked against the ID token, so fail early with a clear
    # configuration error instead of a confusing token validation failure.
    if str(document["issuer"]).rstrip("/") != issuer.rstrip("/"):
        raise ValueError("Keycloak discovery issuer does not match the configured issuer")

    _cache_set(cache_key, document, DISCOVERY_CACHE_TTL_SECONDS)
    return document


def _get_jwk_client(jwks_uri: str) -> jwt.PyJWKClient:
    client = _jwk_clients.get(jwks_uri)
    if client is None:
        client = jwt.PyJWKClient(jwks_uri, cache_jwk_set=True, timeout=10)
        _jwk_clients[jwks_uri] = client
    return client


class KeycloakOIDCProvider(OauthAdapter):
    """Keycloak OpenID Connect provider.

    Keycloak is configured as an instance-wide OIDC identity provider. The
    authorization-code flow is used, and the ID token is validated against the
    realm JWKS before the userinfo endpoint is trusted.
    """

    provider = "keycloak"
    scope = "openid email profile"

    def __init__(
        self,
        request,
        code=None,
        state=None,
        nonce=None,
        callback=None,
        discovery=None,
        callback_path="/auth/keycloak/callback/",
    ):
        (
            KEYCLOAK_SERVER_URL,
            KEYCLOAK_REALM,
            KEYCLOAK_CLIENT_ID,
            KEYCLOAK_CLIENT_SECRET,
            KEYCLOAK_REQUIRE_VERIFIED_EMAIL,
            IS_KEYCLOAK_ENABLED,
        ) = get_configuration_value(
            [
                {
                    "key": "KEYCLOAK_SERVER_URL",
                    "default": os.environ.get("KEYCLOAK_SERVER_URL"),
                },
                {
                    "key": "KEYCLOAK_REALM",
                    "default": os.environ.get("KEYCLOAK_REALM"),
                },
                {
                    "key": "KEYCLOAK_CLIENT_ID",
                    "default": os.environ.get("KEYCLOAK_CLIENT_ID"),
                },
                {
                    "key": "KEYCLOAK_CLIENT_SECRET",
                    "default": os.environ.get("KEYCLOAK_CLIENT_SECRET"),
                },
                {
                    "key": "KEYCLOAK_REQUIRE_VERIFIED_EMAIL",
                    "default": os.environ.get("KEYCLOAK_REQUIRE_VERIFIED_EMAIL", "1"),
                },
                {
                    "key": "IS_KEYCLOAK_ENABLED",
                    "default": os.environ.get("IS_KEYCLOAK_ENABLED", "0"),
                },
            ]
        )

        if not (
            IS_KEYCLOAK_ENABLED == "1"
            and KEYCLOAK_SERVER_URL
            and KEYCLOAK_REALM
            and KEYCLOAK_CLIENT_ID
            and KEYCLOAK_CLIENT_SECRET
        ):
            raise AuthenticationException(
                error_code=AUTHENTICATION_ERROR_CODES["KEYCLOAK_NOT_CONFIGURED"],
                error_message="KEYCLOAK_NOT_CONFIGURED",
            )

        # A callback (code exchange) must always be bound to the nonce stored at
        # initiation. Fail closed if the session no longer has it.
        if code and not nonce:
            logger.warning("Keycloak callback is missing the session nonce")
            raise AuthenticationException(
                error_code=AUTHENTICATION_ERROR_CODES["KEYCLOAK_OAUTH_PROVIDER_ERROR"],
                error_message="KEYCLOAK_OAUTH_PROVIDER_ERROR",
            )

        server_url = str(KEYCLOAK_SERVER_URL).strip().rstrip("/")
        realm = str(KEYCLOAK_REALM).strip()
        parsed_server_url = urlparse(server_url)
        if (
            parsed_server_url.scheme not in ("http", "https")
            or not parsed_server_url.netloc
            or parsed_server_url.query
            or parsed_server_url.fragment
        ):
            raise AuthenticationException(
                error_code=AUTHENTICATION_ERROR_CODES["KEYCLOAK_NOT_CONFIGURED"],
                error_message="KEYCLOAK_NOT_CONFIGURED",
            )
        if not REALM_NAME_PATTERN.match(realm):
            raise AuthenticationException(
                error_code=AUTHENTICATION_ERROR_CODES["KEYCLOAK_NOT_CONFIGURED"],
                error_message="KEYCLOAK_NOT_CONFIGURED",
            )

        self.issuer = f"{server_url}/realms/{realm}"
        # Fail closed: only an explicit "0" disables the verified-email check.
        self.require_verified_email = str(KEYCLOAK_REQUIRE_VERIFIED_EMAIL).strip() != "0"
        self.nonce = nonce

        try:
            self.discovery = discovery or get_keycloak_discovery_document(self.issuer)
        except Exception:
            logger.warning("Unable to load Keycloak OIDC discovery document")
            raise AuthenticationException(
                error_code=AUTHENTICATION_ERROR_CODES["KEYCLOAK_OAUTH_PROVIDER_ERROR"],
                error_message="KEYCLOAK_OAUTH_PROVIDER_ERROR",
            )

        client_id = KEYCLOAK_CLIENT_ID
        client_secret = KEYCLOAK_CLIENT_SECRET

        redirect_uri = f"""{"https" if request.is_secure() else "http"}://{request.get_host()}{callback_path}"""
        url_params = {
            "client_id": client_id,
            "scope": self.scope,
            "redirect_uri": redirect_uri,
            "response_type": "code",
            "state": state,
        }
        if nonce:
            url_params["nonce"] = nonce
        auth_url = f"{self.discovery['authorization_endpoint']}?{urlencode(url_params)}"

        super().__init__(
            request,
            self.provider,
            client_id,
            self.scope,
            redirect_uri,
            auth_url,
            self.discovery["token_endpoint"],
            self.discovery["userinfo_endpoint"],
            client_secret,
            code,
            callback=callback,
        )

    def authentication_error_code(self):
        return "KEYCLOAK_OAUTH_PROVIDER_ERROR"

    def get_user_token(self, data, headers=None):
        try:
            response = requests.post(
                self.get_token_url(),
                data=data,
                headers=headers or {},
                timeout=10,
            )
            response.raise_for_status()
            return response.json()
        except (requests.RequestException, ValueError):
            logger.warning("Error getting token from Keycloak")
            raise AuthenticationException(
                error_code=AUTHENTICATION_ERROR_CODES["KEYCLOAK_OAUTH_PROVIDER_ERROR"],
                error_message="KEYCLOAK_OAUTH_PROVIDER_ERROR",
            )

    def get_user_response(self):
        try:
            headers = {"Authorization": f"Bearer {self.token_data.get('access_token')}"}
            response = requests.get(self.get_user_info_url(), headers=headers, timeout=10)
            response.raise_for_status()
            return response.json()
        except (requests.RequestException, ValueError):
            # Do not log headers here: they carry the access token.
            logger.warning("Error getting user response from Keycloak")
            raise AuthenticationException(
                error_code=AUTHENTICATION_ERROR_CODES["KEYCLOAK_OAUTH_PROVIDER_ERROR"],
                error_message="KEYCLOAK_OAUTH_PROVIDER_ERROR",
            )

    def _validate_id_token(self, id_token):
        """Validate the ID token signature and claims before trusting userinfo."""
        try:
            header = jwt.get_unverified_header(id_token)
            algorithm = header.get("alg")
            if algorithm not in ALLOWED_ID_TOKEN_ALGORITHMS:
                raise ValueError("Unsupported ID token signing algorithm")

            signing_key = _get_jwk_client(self.discovery["jwks_uri"]).get_signing_key_from_jwt(id_token)
            claims = jwt.decode(
                id_token,
                signing_key.key,
                algorithms=[algorithm],
                audience=self.client_id,
                issuer=self.discovery["issuer"],
                leeway=30,
                options={"require": ["exp", "iat", "sub", "aud", "iss"]},
            )
        except Exception:
            # Never surface token contents or verification details to the
            # browser. A failed validation is always an authentication failure.
            logger.warning("Keycloak ID token validation failed")
            raise AuthenticationException(
                error_code=AUTHENTICATION_ERROR_CODES["KEYCLOAK_OAUTH_PROVIDER_ERROR"],
                error_message="KEYCLOAK_OAUTH_PROVIDER_ERROR",
            )

        if self.nonce:
            token_nonce = claims.get("nonce")
            if not token_nonce or not secrets.compare_digest(str(token_nonce), str(self.nonce)):
                logger.warning("Keycloak ID token nonce mismatch")
                raise AuthenticationException(
                    error_code=AUTHENTICATION_ERROR_CODES["KEYCLOAK_OAUTH_PROVIDER_ERROR"],
                    error_message="KEYCLOAK_OAUTH_PROVIDER_ERROR",
                )

        # When Keycloak emits `azp`, make sure the token was issued to this
        # client and not merely addressed to it through an audience mapper.
        authorized_party = claims.get("azp")
        if authorized_party and authorized_party != self.client_id:
            logger.warning("Keycloak ID token was issued to a different client")
            raise AuthenticationException(
                error_code=AUTHENTICATION_ERROR_CODES["KEYCLOAK_OAUTH_PROVIDER_ERROR"],
                error_message="KEYCLOAK_OAUTH_PROVIDER_ERROR",
            )

        return claims

    def set_token_data(self):
        data = {
            "code": self.code,
            "client_id": self.client_id,
            "client_secret": self.client_secret,
            "redirect_uri": self.redirect_uri,
            "grant_type": "authorization_code",
        }
        token_response = self.get_user_token(data=data, headers={"Accept": "application/json"})

        id_token = token_response.get("id_token")
        access_token = token_response.get("access_token")
        if not id_token or not access_token:
            logger.warning("Keycloak token response is missing an ID or access token")
            raise AuthenticationException(
                error_code=AUTHENTICATION_ERROR_CODES["KEYCLOAK_OAUTH_PROVIDER_ERROR"],
                error_message="KEYCLOAK_OAUTH_PROVIDER_ERROR",
            )

        self._validate_id_token(id_token=id_token)

        expires_in = token_response.get("expires_in")
        refresh_expires_in = token_response.get("refresh_expires_in")
        super().set_token_data(
            {
                "access_token": access_token,
                "refresh_token": token_response.get("refresh_token", None),
                "access_token_expired_at": (
                    datetime.now(tz=pytz.utc) + timedelta(seconds=int(expires_in)) if expires_in else None
                ),
                "refresh_token_expired_at": (
                    datetime.now(tz=pytz.utc) + timedelta(seconds=int(refresh_expires_in))
                    if refresh_expires_in
                    else None
                ),
                "id_token": id_token,
            }
        )

    def set_user_data(self):
        user_info_response = self.get_user_response()

        if self.require_verified_email and user_info_response.get("email_verified") is not True:
            logger.warning("Keycloak returned an unverified email address")
            raise AuthenticationException(
                error_code=AUTHENTICATION_ERROR_CODES["OAUTH_PROVIDER_UNVERIFIED_EMAIL"],
                error_message="OAUTH_PROVIDER_UNVERIFIED_EMAIL",
            )

        first_name = user_info_response.get("given_name") or ""
        last_name = user_info_response.get("family_name") or ""
        display_name = user_info_response.get("name") or user_info_response.get("preferred_username") or ""

        # Some Keycloak setups only map a full name. Split it as a fallback so
        # the Plane profile still has sensible first/last names.
        if not first_name and display_name:
            name_parts = str(display_name).strip().split(" ", 1)
            first_name = name_parts[0]
            last_name = name_parts[1] if len(name_parts) > 1 else ""

        super().set_user_data(
            {
                "email": user_info_response.get("email"),
                "user": {
                    "provider_id": user_info_response.get("sub"),
                    "email": user_info_response.get("email"),
                    "avatar": user_info_response.get("picture"),
                    "first_name": first_name,
                    "last_name": last_name,
                    "display_name": display_name,
                    "is_password_autoset": True,
                },
            }
        )
