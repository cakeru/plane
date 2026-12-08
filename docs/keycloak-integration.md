# Keycloak SSO integration for Plane (self-hosted R&D)

**Status:** research + working prototype on `cakeru/plane`, branch `feat/keycloak-oidc-sso`.

This document explains how Plane's authentication works, why Keycloak can be integrated
without the paid SSO feature, what was implemented in this fork, how to configure it,
and what is still missing compared with Plane's commercial SSO.

---

## 1. Findings

### 1.1 Plane's open-source authentication model is pluggable

The open-source repository ships these login methods:

| Method           | Backend provider                                              | Frontend                        |
| ---------------- | ------------------------------------------------------------- | ------------------------------- |
| Email + password | `apps/api/plane/authentication/provider/credentials/email.py` | shared auth forms               |
| Magic code       | `.../provider/credentials/magic_code.py`                      | shared auth forms               |
| Google OAuth     | `.../provider/oauth/google.py`                                | `apps/web/hooks/oauth/core.tsx` |
| GitHub OAuth     | `.../provider/oauth/github.py`                                | same                            |
| GitLab OAuth     | `.../provider/oauth/gitlab.py`                                | same                            |
| Gitea OAuth      | `.../provider/oauth/gitea.py`                                 | same                            |

Every OAuth provider extends `OauthAdapter` (`apps/api/plane/authentication/adapter/oauth.py`),
which in turn extends `Adapter` (`.../adapter/base.py`). The base adapter owns the important
login invariants:

- signup enable/disable (`ENABLE_SIGNUP`) and invitation checks,
- deactivated-account and bot-account rejection,
- user creation, profile creation, account linking, login timestamps,
- optional profile sync from the identity provider,
- session login through `user_login()`.

Adding a provider therefore does **not** require touching the session or user model.

### 1.2 OIDC/SAML is not in the open-source tree

A repository-wide search for `OIDC`, `SAML`, `OpenID`, and `Keycloak` finds only:

- marketing copy in `apps/web/components/workspace/billing/comparison/plans.tsx`,
- translated UI strings under `packages/i18n/src/locales/*/auth.json`,
- empty extension stubs such as `packages/types/src/instance/auth-ee.ts`.

The actual paid SSO implementation lives outside this repository (Plane's commercial
edition/cloud code). There is no license check to bypass and no hidden OIDC endpoint to
enable: the feature is absent from the OSS codebase.

### 1.3 Consequence

Keycloak speaks standard OpenID Connect. A standard OIDC provider implemented against the
existing `OauthAdapter` gives us the login experience the paid feature provides, using our
own code and without a license key. It is not a fork of Plane's proprietary implementation;
it is an independent AGPL implementation in this fork.

**Recommended approach:** add Keycloak as a first-class instance-wide OIDC provider. This is
what the prototype does. Workspace-scoped SSO and domain verification are a separate,
larger project (see §9).

---

## 2. What was implemented

### 2.1 Login flow

```mermaid
sequenceDiagram
    participant B as Browser
    participant W as Plane web
    participant A as Plane API
    participant K as Keycloak

    B->>W: Open sign-in page
    W->>A: GET /api/instances/
    A-->>W: config.is_keycloak_enabled = true
    B->>A: GET /auth/keycloak/?next_path=...
    A->>A: create state + nonce, store in session
    A->>K: GET {issuer}/.well-known/openid-configuration
    A-->>B: 302 to Keycloak authorization endpoint
    B->>K: Authenticate user
    K-->>B: 302 /auth/keycloak/callback/?code=...&state=...
    B->>A: GET callback
    A->>A: validate state (single-use)
    A->>K: POST token endpoint (code + client secret)
    K-->>A: access_token, id_token, refresh_token
    A->>K: GET JWKS
    A->>A: verify ID token signature, iss, aud, exp, nonce
    A->>K: GET userinfo (access token)
    K-->>A: sub, email, email_verified, name, picture
    A->>A: create/link user, login session, run invite workflow
    A-->>B: 302 back to Plane
```

### 2.2 Backend

| File                                                                 | Change                                                                                                                                                         |
| -------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `apps/api/plane/authentication/provider/oauth/keycloak.py`           | New `KeycloakOIDCProvider`: discovery, authorization URL with state + nonce, token exchange, JWKS/ID-token validation, userinfo mapping, verified-email policy |
| `apps/api/plane/authentication/views/app/keycloak.py`                | New web initiate/callback views                                                                                                                                |
| `apps/api/plane/authentication/views/space/keycloak.py`              | New Spaces initiate/callback views (separate redirect URI)                                                                                                     |
| `apps/api/plane/authentication/urls.py`                              | Routes `/auth/keycloak/`, `/auth/keycloak/callback/`, `/auth/spaces/keycloak/`, `/auth/spaces/keycloak/callback/`                                              |
| `apps/api/plane/authentication/views/__init__.py`                    | Export the new views                                                                                                                                           |
| `apps/api/plane/authentication/adapter/error.py`                     | `KEYCLOAK_NOT_CONFIGURED`, `KEYCLOAK_OAUTH_PROVIDER_ERROR`                                                                                                     |
| `apps/api/plane/authentication/adapter/oauth.py`                     | Provider → error-code mapping                                                                                                                                  |
| `apps/api/plane/authentication/adapter/base.py`                      | `ENABLE_KEYCLOAK_SYNC` support                                                                                                                                 |
| `apps/api/plane/utils/instance_config_variables/core.py`             | Seed the new `InstanceConfiguration` keys                                                                                                                      |
| `apps/api/plane/license/api/views/instance.py`                       | Expose `is_keycloak_enabled` to the frontends                                                                                                                  |
| `apps/api/.env.example`                                              | Documented environment variables                                                                                                                               |
| `apps/api/plane/tests/unit/views/test_keycloak_provider.py`          | Provider unit tests                                                                                                                                            |
| `apps/api/plane/tests/contract/app/test_oauth_callback_state_app.py` | Keycloak added to OAuth state regression tests                                                                                                                 |

### 2.3 Frontend

| File                                                         | Change                                         |
| ------------------------------------------------------------ | ---------------------------------------------- |
| `packages/types/src/instance/auth.ts`                        | Keycloak login medium + config keys            |
| `packages/types/src/instance/base.ts`                        | `is_keycloak_enabled`                          |
| `packages/constants/src/auth/core.ts`                        | "Keycloak" label                               |
| `apps/web/hooks/oauth/core.tsx`                              | Keycloak button on web sign-in/sign-up         |
| `apps/space/hooks/oauth/core.tsx`                            | Keycloak button on Spaces sign-in/sign-up      |
| `apps/web/helpers/authentication.helper.tsx`                 | Error message mapping                          |
| `apps/space/helpers/authentication.helper.tsx`               | Error message mapping                          |
| `apps/admin/hooks/oauth/core.tsx` + `index.ts`               | Keycloak card on the admin authentication page |
| `apps/admin/components/authentication/keycloak-config.tsx`   | Enable/disable card                            |
| `apps/admin/app/(all)/(dashboard)/authentication/keycloak/*` | Configuration form and page                    |
| `apps/admin/app/routes.ts`                                   | `/authentication/keycloak` route               |
| `apps/admin/components/common/header/core.ts`                | Breadcrumb label                               |
| `apps/*/app/assets/logos/keycloak-logo.svg`                  | Keycloak logo                                  |

### 2.4 Configuration keys

| Key                               | Default | Encrypted | Meaning                                                           |
| --------------------------------- | ------- | --------- | ----------------------------------------------------------------- |
| `IS_KEYCLOAK_ENABLED`             | `0`     | no        | Show the Keycloak button and accept Keycloak logins               |
| `KEYCLOAK_SERVER_URL`             | –       | no        | Base URL, e.g. `https://sso.example.com`; no `/realms/...` suffix |
| `KEYCLOAK_REALM`                  | –       | no        | Realm name, e.g. `plane`                                          |
| `KEYCLOAK_CLIENT_ID`              | –       | no        | OIDC client ID                                                    |
| `KEYCLOAK_CLIENT_SECRET`          | –       | yes       | OIDC client secret (encrypted in the database)                    |
| `KEYCLOAK_REQUIRE_VERIFIED_EMAIL` | `1`     | no        | Reject unverified Keycloak emails when `1`                        |
| `ENABLE_KEYCLOAK_SYNC`            | `0`     | no        | Refresh name/avatar from Keycloak on later logins                 |

These are normal `InstanceConfiguration` rows. On container start,
`python manage.py configure_instance` creates any missing rows from the environment, so
existing installations pick them up after an API restart.

There is **no database migration** for this integration. The new provider reuses the
existing `User` and `Account` tables.

---

## 3. Keycloak setup

### 3.1 Create the realm and client

1. Create a realm, for example `plane`.
2. Create a client:
   - **Client type:** OpenID Connect
   - **Client ID:** `plane` (or any value; it must match `KEYCLOAK_CLIENT_ID`)
   - **Client authentication:** ON (confidential client)
   - **Standard flow:** ON
   - **Direct access grants:** OFF
3. Under **Credentials**, copy the client secret into `KEYCLOAK_CLIENT_SECRET`.
4. Under **Valid redirect URIs**, add:
   - `https://app.example.com/auth/keycloak/callback/`
   - `https://app.example.com/auth/spaces/keycloak/callback/` (only if Spaces is used)
   - `http://localhost:8000/auth/keycloak/callback/` for local development
5. Under **Web origins**, add the Plane web origin, e.g. `https://app.example.com`.
6. Ensure the built-in `email` and `profile` client scopes are assigned (they are by
   default). They provide `email`, `email_verified`, `given_name`, `family_name`, `name`,
   and `picture` to the userinfo endpoint.

The redirect URI must be reachable by the browser. It is the Plane **API** host, not the
web-app host, because `/auth/*` is served by `apps/api`. With the bundled proxy this is the
same public origin.

### 3.2 Users and email verification

Plane links accounts by email. To prevent a Keycloak user from claiming an existing Plane
email address, the provider requires `email_verified = true` by default. In Keycloak:

- set the user's email and mark it verified, or
- configure your LDAP/user federation to mark emails verified, or
- set `KEYCLOAK_REQUIRE_VERIFIED_EMAIL=0` only if your realm is fully trusted and users
  cannot edit their own email addresses.

### 3.3 Issuer/frontend URL

Keycloak must advertise the same issuer that Plane uses. If Keycloak runs behind a reverse
proxy, set its frontend URL, for example:

```bash
KC_HOSTNAME=https://sso.example.com
```

The discovery document's `issuer` must equal
`{KEYCLOAK_SERVER_URL}/realms/{KEYCLOAK_REALM}`. The provider rejects a mismatch with a
configuration error rather than silently accepting tokens from a differently-named issuer.

---

## 4. Plane setup

### 4.1 Environment variables

Add to `apps/api/.env` (or your deployment secret store):

```bash
IS_KEYCLOAK_ENABLED=1
KEYCLOAK_SERVER_URL=https://sso.example.com
KEYCLOAK_REALM=plane
KEYCLOAK_CLIENT_ID=plane
KEYCLOAK_CLIENT_SECRET=replace-me
KEYCLOAK_REQUIRE_VERIFIED_EMAIL=1
ENABLE_KEYCLOAK_SYNC=0
```

Then restart the `api` service so `configure_instance` loads the rows:

```bash
docker compose restart api
# or recreate the container if your deployment mounts a new env file
```

### 4.2 Admin UI

Open the admin app at `/god-mode/authentication`. A **Keycloak** card appears next to
Google/GitHub/GitLab/Gitea. Configure the server URL, realm, client ID and secret, save,
then enable the toggle. The same page shows the callback URLs to paste into Keycloak.

The admin API stores the client secret encrypted, using the same mechanism as the other
OAuth providers.

### 4.3 Restricting login to Keycloak

The OSS product lets an instance administrator disable other methods on the same page.
A typical SSO-only setup:

1. Enable Keycloak and verify a login.
2. Disable magic code and password login.
3. Disable Google/GitHub/GitLab/Gitea.
4. Set `ENABLE_SIGNUP=0` if accounts must be invited first (Keycloak users with no invite
   will be rejected; invite them from Plane first).

The admin UI refuses to disable the last remaining authentication method.

---

## 5. Verification checklist

1. `GET /api/instances/` returns `"is_keycloak_enabled": true`.
2. The sign-in page shows **Continue with Keycloak**.
3. Clicking it redirects to Keycloak, then back to Plane, and the user is signed in.
4. A user with `email_verified=false` is rejected while
   `KEYCLOAK_REQUIRE_VERIFIED_EMAIL=1` (error code `5124`).
5. A user disabled/deactivated in Plane cannot log in (inherited from the base adapter).
6. With `ENABLE_SIGNUP=0`, a Keycloak user without an invitation is rejected (code `5015`).
7. The member list shows `keycloak` as the last login medium.
8. Replaying a callback with a stale/missing `state` or `nonce` fails.

The prototype was also exercised against a real Keycloak **26.0.8** instance using the
sandbox realm export in this repository: the authorization-code flow, ID-token nonce,
JWKS signature validation, userinfo claims (`email_verified`, names), and Plane user
creation all succeeded end to end.

Backend tests:

```bash
# Full test stack (see apps/api/tests/RUNNING_TESTS.md)
docker compose -f docker-compose-test.yml run --rm --build api-tests \
  pytest -m unit apps/api/plane/tests/unit/views/test_keycloak_provider.py

# OAuth state regression suite, now including Keycloak
docker compose -f docker-compose-test.yml run --rm --build api-tests \
  pytest apps/api/plane/tests/contract/app/test_oauth_callback_state_app.py
```

---

## 6. Security design

The prototype deliberately goes further than the existing OAuth providers:

- **State** is random, stored in the server-side session, single-use, and compared with
  `secrets.compare_digest` through the existing `validate_oauth_state()` helper.
- **Nonce** is random, stored in the session, sent in the authorization request, and
  required in the ID token. This blocks ID-token replay.
- **ID token** is validated with PyJWT against the realm JWKS: signature, `iss`, `aud`,
  `exp`, `iat`, `sub`, and `nonce`. Asymmetric algorithms only (Keycloak's default is
  RS256). The JWKS client caches keys per process.
- **Userinfo** is fetched with the access token over TLS and is only trusted after the ID
  token validates.
- **Verified email** is required by default, closing the account-takeover path where a
  Keycloak user could set an arbitrary email that matches an existing Plane account. The
  same advisory class (`GHSA-7j95-vh8g-f365`) shaped the Gitea/Google/GitHub providers.
- **Client secret** is stored encrypted in `InstanceConfiguration` and is never logged.
- **Error handling** never echoes token contents or provider responses to the browser; the
  user gets a stable error code.
- **Open redirects** use the repository's `validate_next_path()` /
  `get_safe_redirect_url()` helpers and the session-stored host.
- **Inherited protections**: signup policy, invitations, deactivated accounts, bot-account
  rejection, session rotation on login.

Operational notes:

- Serve Plane and Keycloak over HTTPS. `SECURE_PROXY_SSL_HEADER` is already set in
  production settings, so the callback URI is built with `https` behind a TLS proxy.
- `KEYCLOAK_SERVER_URL` is administrator-controlled and may legitimately point at an
  internal Docker/Kubernetes hostname. Protect the admin app; do not expose it publicly.
- PKCE is not implemented because this is a confidential client with a client secret.
  Adding PKCE is a good hardening step if the client is ever made public.

---

## 7. Why not just patch the paid feature?

There is nothing to patch in this repository:

- the OSS tree contains no OIDC/SAML provider, models, APIs, or license checks for SSO;
- the marketing strings and `auth-ee.ts` stubs are not an implementation;
- the commercial implementation is closed source.

Implementing a standard provider is therefore less risky than trying to reverse-engineer a
proprietary module. Our code is self-contained, uses the same adapter contract as the
built-in providers, and remains AGPL-3.0 like the rest of the fork.

---

## 8. Limitations vs. Plane's paid SSO

| Capability                 | This implementation                                         | Paid Plane SSO |
| -------------------------- | ----------------------------------------------------------- | -------------- |
| OIDC login                 | Yes (Keycloak and any standard OIDC IdP with small changes) | Yes            |
| SAML                       | No                                                          | Yes            |
| Scope                      | Instance-wide                                               | Per workspace  |
| Domain verification        | No                                                          | Yes (DNS TXT)  |
| Enforce SSO for a domain   | No (manually disable other methods)                         | Yes            |
| IdP-initiated logout (SLO) | No                                                          | Yes            |
| SCIM / group provisioning  | No                                                          | Varies by plan |
| Role/group mapping         | No                                                          | Varies by plan |
| Mobile deep-link flow      | No special handling                                         | Yes            |

For a self-hosted team that wants "log in with our Keycloak", the implemented flow covers
the important path. The table is the honest gap if you need per-workspace IdPs or SAML.

---

## 9. Future work: workspace-scoped SSO (design sketch)

To match the commercial feature more closely, add:

1. **Model** `WorkspaceSSOProvider`
   - `workspace` FK, `provider_type` (`oidc`/`saml`), `enabled`,
     `config` (encrypted JSON: issuer, client id/secret, domain),
     `verified_domain`, `domain_verification_token`, `is_domain_verified`.
2. **Domain verification**
   - Admin enters a domain; Plane issues a TXT record value; a background task verifies it.
3. **Login discovery**
   - Email-first login: user enters email → API looks up a verified domain → redirects to
     that workspace's IdP. A workspace-specific URL (`/auth/sso/<workspace-slug>/`) is a
     simpler alternative.
4. **Enforcement**
   - If a domain is SSO-enforced, reject password/magic-code login for that domain and
     reject OIDC logins from a different provider.
5. **Workspace auto-join**
   - On first SSO login, optionally add the user to the workspace with a configured role.
6. **SAML**
   - Add `python3-saml` (or `pysaml2`) and a parallel `SamlAdapter`; the callback/session
     flow can stay the same.
7. **SLO and SCIM**
   - RP-initiated logout via the OIDC `end_session_endpoint`;
   - SCIM 2.0 endpoint for user/group lifecycle.

None of this requires changing the provider contract implemented here; it adds models,
discovery, and policy on top.

---

## 10. Local Keycloak sandbox

A minimal development stack is in `deployments/keycloak-dev/`:

```bash
docker compose -f deployments/keycloak-dev/docker-compose.yml up -d
```

- Keycloak: <http://localhost:8080>
- Admin console: <http://localhost:8080/admin> (`admin` / `admin`)
- Imported realm: `plane`
- Imported client: `plane`, secret `plane-dev-secret`
- Demo user: `demo` / `demo`, email `demo@example.com` (verified)

Point Plane at it:

```bash
KEYCLOAK_SERVER_URL=http://localhost:8080
KEYCLOAK_REALM=plane
KEYCLOAK_CLIENT_ID=plane
KEYCLOAK_CLIENT_SECRET=plane-dev-secret
IS_KEYCLOAK_ENABLED=1
```

**Networking gotcha:** the browser and the Plane API must both resolve
`KEYCLOAK_SERVER_URL`, and Keycloak must advertise that same URL as its issuer. The easiest
local setup is Keycloak in Docker plus the Plane API running on the host (so both use
`http://localhost:8080`). If the API also runs in Docker, use a hostname that resolves in
both places (for example `keycloak.local` in `/etc/hosts` and Docker `extra_hosts`) and set
`KC_HOSTNAME` to that hostname. Do not use `http://keycloak:8080` from the API while the
browser uses `http://localhost:8080`: the discovery issuer check will reject the mismatch.

The realm export is a development convenience only. It uses a known client secret and a
demo password; never import it into production.

---

## 11. Files worth reading first

1. `apps/api/plane/authentication/adapter/base.py` — login invariants.
2. `apps/api/plane/authentication/adapter/oauth.py` — OAuth contract.
3. `apps/api/plane/authentication/provider/oauth/keycloak.py` — the new provider.
4. `apps/api/plane/authentication/views/app/keycloak.py` — web flow.
5. `apps/api/plane/license/api/views/instance.py` — how the frontend learns the provider is on.
6. `apps/web/hooks/oauth/core.tsx` — how the button is rendered.
7. `apps/admin/app/(all)/(dashboard)/authentication/keycloak/` — admin configuration.
