# Copyright (c) 2023-present Plane Software, Inc. and contributors
# SPDX-License-Identifier: AGPL-3.0-only
# See the LICENSE file for details.

from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, urlparse

import jwt as pyjwt
import pytest
import requests
from cryptography.hazmat.primitives.asymmetric import rsa
from django.test import RequestFactory

from plane.authentication.adapter.error import AUTHENTICATION_ERROR_CODES, AuthenticationException
from plane.authentication.provider.oauth import keycloak as keycloak_provider
from plane.authentication.provider.oauth.keycloak import KeycloakOIDCProvider

DISCOVERY_DOCUMENT = {
    "issuer": "https://sso.example.com/realms/plane",
    "authorization_endpoint": "https://sso.example.com/realms/plane/protocol/openid-connect/auth",
    "token_endpoint": "https://sso.example.com/realms/plane/protocol/openid-connect/token",
    "userinfo_endpoint": "https://sso.example.com/realms/plane/protocol/openid-connect/userinfo",
    "jwks_uri": "https://sso.example.com/realms/plane/protocol/openid-connect/certs",
}


@pytest.fixture
def keycloak_env(monkeypatch, settings):
    # Read provider configuration from the environment instead of the database
    settings.SKIP_ENV_VAR = False
    monkeypatch.setenv("KEYCLOAK_SERVER_URL", "https://sso.example.com")
    monkeypatch.setenv("KEYCLOAK_REALM", "plane")
    monkeypatch.setenv("KEYCLOAK_CLIENT_ID", "plane")
    monkeypatch.setenv("KEYCLOAK_CLIENT_SECRET", "client-secret")
    monkeypatch.setenv("IS_KEYCLOAK_ENABLED", "1")
    return monkeypatch


def _provider(**kwargs):
    return KeycloakOIDCProvider(
        request=RequestFactory().get("/"),
        discovery=DISCOVERY_DOCUMENT,
        **kwargs,
    )


class _DiscoveryResponse:
    def __init__(self, document):
        self._document = document

    def raise_for_status(self):
        return None

    def json(self):
        return self._document


@pytest.mark.unit
class TestKeycloakDiscovery:
    def test_discovery_document_requires_matching_issuer(self, monkeypatch):
        monkeypatch.setattr(keycloak_provider, "_cache_get", lambda _key: None)
        monkeypatch.setattr(keycloak_provider, "_cache_set", lambda *args, **kwargs: None)
        mismatched = {**DISCOVERY_DOCUMENT, "issuer": "https://other.example.com/realms/plane"}
        monkeypatch.setattr(requests, "get", lambda *args, **kwargs: _DiscoveryResponse(mismatched))

        with pytest.raises(ValueError):
            keycloak_provider.get_keycloak_discovery_document(DISCOVERY_DOCUMENT["issuer"])

    def test_discovery_document_is_returned(self, monkeypatch):
        monkeypatch.setattr(keycloak_provider, "_cache_get", lambda _key: None)
        monkeypatch.setattr(keycloak_provider, "_cache_set", lambda *args, **kwargs: None)
        monkeypatch.setattr(requests, "get", lambda *args, **kwargs: _DiscoveryResponse(DISCOVERY_DOCUMENT))

        document = keycloak_provider.get_keycloak_discovery_document(DISCOVERY_DOCUMENT["issuer"])

        assert document == DISCOVERY_DOCUMENT


@pytest.mark.unit
class TestKeycloakProviderConfiguration:
    def test_disabled_provider_is_not_configured(self, keycloak_env):
        keycloak_env.setenv("IS_KEYCLOAK_ENABLED", "0")

        with pytest.raises(AuthenticationException) as exc_info:
            _provider()

        assert exc_info.value.error_code == AUTHENTICATION_ERROR_CODES["KEYCLOAK_NOT_CONFIGURED"]

    def test_enabled_provider_builds_authorization_url(self, keycloak_env):
        provider = _provider(state="state-value", nonce="nonce-value")

        auth_url = urlparse(provider.get_auth_url())
        params = parse_qs(auth_url.query)

        assert f"{auth_url.scheme}://{auth_url.netloc}{auth_url.path}" == DISCOVERY_DOCUMENT["authorization_endpoint"]
        assert params["client_id"] == ["plane"]
        assert params["scope"] == ["openid email profile"]
        assert params["response_type"] == ["code"]
        assert params["state"] == ["state-value"]
        assert params["nonce"] == ["nonce-value"]
        assert params["redirect_uri"] == ["http://testserver/auth/keycloak/callback/"]

    def test_space_callback_path_is_used_for_space_logins(self, keycloak_env):
        provider = KeycloakOIDCProvider(
            request=RequestFactory().get("/"),
            discovery=DISCOVERY_DOCUMENT,
            state="state-value",
            nonce="nonce-value",
            callback_path="/auth/spaces/keycloak/callback/",
        )

        params = parse_qs(urlparse(provider.get_auth_url()).query)

        assert params["redirect_uri"] == ["http://testserver/auth/spaces/keycloak/callback/"]

    def test_invalid_realm_is_rejected(self, keycloak_env):
        keycloak_env.setenv("KEYCLOAK_REALM", "../other-realm")

        with pytest.raises(AuthenticationException) as exc_info:
            _provider()

        assert exc_info.value.error_code == AUTHENTICATION_ERROR_CODES["KEYCLOAK_NOT_CONFIGURED"]

    def test_invalid_server_url_is_rejected(self, keycloak_env):
        keycloak_env.setenv("KEYCLOAK_SERVER_URL", "javascript://sso.example.com")

        with pytest.raises(AuthenticationException) as exc_info:
            _provider()

        assert exc_info.value.error_code == AUTHENTICATION_ERROR_CODES["KEYCLOAK_NOT_CONFIGURED"]


@pytest.mark.unit
class TestKeycloakUserData:
    def _provider_with_token(self, **kwargs):
        provider = _provider(**kwargs)
        # Equivalent to OauthAdapter.set_token_data(), which the provider
        # override normally fills from a real Keycloak token response.
        provider.token_data = {"access_token": "access-token"}
        return provider

    def test_verified_email_is_required(self, keycloak_env, monkeypatch):
        provider = self._provider_with_token()
        monkeypatch.setattr(
            provider,
            "get_user_response",
            lambda: {"sub": "user-id", "email": "user@example.com", "email_verified": False},
        )

        with pytest.raises(AuthenticationException) as exc_info:
            provider.set_user_data()

        assert exc_info.value.error_code == AUTHENTICATION_ERROR_CODES["OAUTH_PROVIDER_UNVERIFIED_EMAIL"]

    def test_unverified_email_can_be_allowed_explicitly(self, keycloak_env, monkeypatch):
        keycloak_env.setenv("KEYCLOAK_REQUIRE_VERIFIED_EMAIL", "0")
        provider = self._provider_with_token()
        monkeypatch.setattr(
            provider,
            "get_user_response",
            lambda: {"sub": "user-id", "email": "user@example.com", "email_verified": False},
        )

        provider.set_user_data()

        assert provider.user_data["email"] == "user@example.com"

    def test_keycloak_claims_are_mapped_to_the_plane_profile(self, keycloak_env, monkeypatch):
        provider = self._provider_with_token()
        monkeypatch.setattr(
            provider,
            "get_user_response",
            lambda: {
                "sub": "user-id",
                "email": "user@example.com",
                "email_verified": True,
                "given_name": "Ada",
                "family_name": "Lovelace",
                "name": "Ada Lovelace",
                "preferred_username": "ada",
                "picture": "https://sso.example.com/avatar.png",
            },
        )

        provider.set_user_data()

        assert provider.user_data == {
            "email": "user@example.com",
            "user": {
                "provider_id": "user-id",
                "email": "user@example.com",
                "avatar": "https://sso.example.com/avatar.png",
                "first_name": "Ada",
                "last_name": "Lovelace",
                "display_name": "Ada Lovelace",
                "is_password_autoset": True,
            },
        }

    def test_full_name_is_split_when_given_and_family_names_are_missing(self, keycloak_env, monkeypatch):
        provider = self._provider_with_token()
        monkeypatch.setattr(
            provider,
            "get_user_response",
            lambda: {
                "sub": "user-id",
                "email": "user@example.com",
                "email_verified": True,
                "name": "Grace Hopper",
            },
        )

        provider.set_user_data()

        assert provider.user_data["user"]["first_name"] == "Grace"
        assert provider.user_data["user"]["last_name"] == "Hopper"


@pytest.mark.unit
class TestKeycloakTokenValidation:
    def test_token_response_without_id_token_is_rejected(self, keycloak_env, monkeypatch):
        provider = _provider()
        monkeypatch.setattr(provider, "get_user_token", lambda **kwargs: {"access_token": "access-token"})

        with pytest.raises(AuthenticationException) as exc_info:
            provider.set_token_data()

        assert exc_info.value.error_code == AUTHENTICATION_ERROR_CODES["KEYCLOAK_OAUTH_PROVIDER_ERROR"]

    def test_nonce_mismatch_is_rejected(self, keycloak_env, monkeypatch):
        provider = _provider(nonce="expected-nonce")
        monkeypatch.setattr(provider, "get_user_token", lambda **kwargs: {"access_token": "access-token"})
        monkeypatch.setattr(
            "plane.authentication.provider.oauth.keycloak.jwt.get_unverified_header",
            lambda _token: {"alg": "RS256"},
        )
        monkeypatch.setattr(
            "plane.authentication.provider.oauth.keycloak._get_jwk_client",
            lambda _uri: type(
                "JwkClient",
                (),
                {"get_signing_key_from_jwt": staticmethod(lambda _token: type("Key", (), {"key": "key"})())},
            )(),
        )
        monkeypatch.setattr(
            "plane.authentication.provider.oauth.keycloak.jwt.decode",
            lambda *args, **kwargs: {"sub": "user-id", "nonce": "other-nonce"},
        )

        with pytest.raises(AuthenticationException) as exc_info:
            provider.set_token_data()

        assert exc_info.value.error_code == AUTHENTICATION_ERROR_CODES["KEYCLOAK_OAUTH_PROVIDER_ERROR"]

    def test_signed_id_token_with_matching_claims_is_accepted(self, keycloak_env, monkeypatch):
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        public_key = private_key.public_key()
        provider = _provider(nonce="expected-nonce")
        monkeypatch.setattr(
            "plane.authentication.provider.oauth.keycloak._get_jwk_client",
            lambda _uri: type(
                "JwkClient",
                (),
                {"get_signing_key_from_jwt": staticmethod(lambda _token: type("Key", (), {"key": public_key})())},
            )(),
        )
        now = datetime.now(tz=timezone.utc)
        id_token = pyjwt.encode(
            {
                "iss": DISCOVERY_DOCUMENT["issuer"],
                "aud": "plane",
                "azp": "plane",
                "sub": "user-id",
                "iat": now,
                "exp": now + timedelta(minutes=5),
                "nonce": "expected-nonce",
            },
            private_key,
            algorithm="RS256",
            headers={"kid": "test-key"},
        )

        claims = provider._validate_id_token(id_token)

        assert claims["sub"] == "user-id"

    def test_signed_id_token_with_wrong_audience_is_rejected(self, keycloak_env, monkeypatch):
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        public_key = private_key.public_key()
        provider = _provider(nonce="expected-nonce")
        monkeypatch.setattr(
            "plane.authentication.provider.oauth.keycloak._get_jwk_client",
            lambda _uri: type(
                "JwkClient",
                (),
                {"get_signing_key_from_jwt": staticmethod(lambda _token: type("Key", (), {"key": public_key})())},
            )(),
        )
        now = datetime.now(tz=timezone.utc)
        id_token = pyjwt.encode(
            {
                "iss": DISCOVERY_DOCUMENT["issuer"],
                "aud": "some-other-client",
                "sub": "user-id",
                "iat": now,
                "exp": now + timedelta(minutes=5),
                "nonce": "expected-nonce",
            },
            private_key,
            algorithm="RS256",
            headers={"kid": "test-key"},
        )

        with pytest.raises(AuthenticationException) as exc_info:
            provider._validate_id_token(id_token)

        assert exc_info.value.error_code == AUTHENTICATION_ERROR_CODES["KEYCLOAK_OAUTH_PROVIDER_ERROR"]

    def test_signed_id_token_for_another_client_is_rejected(self, keycloak_env, monkeypatch):
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        public_key = private_key.public_key()
        provider = _provider(nonce="expected-nonce")
        monkeypatch.setattr(
            "plane.authentication.provider.oauth.keycloak._get_jwk_client",
            lambda _uri: type(
                "JwkClient",
                (),
                {"get_signing_key_from_jwt": staticmethod(lambda _token: type("Key", (), {"key": public_key})())},
            )(),
        )
        now = datetime.now(tz=timezone.utc)
        id_token = pyjwt.encode(
            {
                "iss": DISCOVERY_DOCUMENT["issuer"],
                "aud": "plane",
                "azp": "some-other-client",
                "sub": "user-id",
                "iat": now,
                "exp": now + timedelta(minutes=5),
                "nonce": "expected-nonce",
            },
            private_key,
            algorithm="RS256",
            headers={"kid": "test-key"},
        )

        with pytest.raises(AuthenticationException) as exc_info:
            provider._validate_id_token(id_token)

        assert exc_info.value.error_code == AUTHENTICATION_ERROR_CODES["KEYCLOAK_OAUTH_PROVIDER_ERROR"]

    def test_accepted_nonce_sets_token_data(self, keycloak_env, monkeypatch):
        provider = _provider(nonce="expected-nonce")
        monkeypatch.setattr(
            provider,
            "get_user_token",
            lambda **kwargs: {
                "access_token": "access-token",
                "refresh_token": "refresh-token",
                "expires_in": 300,
                "refresh_expires_in": 1800,
                "id_token": "id-token",
            },
        )
        monkeypatch.setattr(
            "plane.authentication.provider.oauth.keycloak.jwt.get_unverified_header",
            lambda _token: {"alg": "RS256"},
        )
        monkeypatch.setattr(
            "plane.authentication.provider.oauth.keycloak._get_jwk_client",
            lambda _uri: type(
                "JwkClient",
                (),
                {"get_signing_key_from_jwt": staticmethod(lambda _token: type("Key", (), {"key": "key"})())},
            )(),
        )
        monkeypatch.setattr(
            "plane.authentication.provider.oauth.keycloak.jwt.decode",
            lambda *args, **kwargs: {"sub": "user-id", "nonce": "expected-nonce"},
        )

        provider.set_token_data()

        assert provider.token_data["access_token"] == "access-token"
        assert provider.token_data["refresh_token"] == "refresh-token"
        assert provider.token_data["id_token"] == "id-token"
