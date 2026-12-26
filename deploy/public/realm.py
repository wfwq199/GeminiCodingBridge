"""Offline Keycloak realm template for a new, dedicated installation."""

import re
import secrets
import uuid
from urllib.parse import urlsplit

HOST = "controller.example.invalid"
SITE = "https://" + HOST
NAME = "gcb-gemini"
RESOURCE = SITE + "/mcp"
CLIENT = "gemini-personal"
OWNER = "gcb-owner"
SCOPE = "workspace:read"


def new_identity():
    return {
        **{
            k: secrets.token_urlsafe(32)
            for k in ("password", "client_secret", "introspection")
        },
        "subject": str(uuid.uuid4()),
        "realm_id": str(uuid.uuid4()),
    }


def representation(keys, *, resource=RESOURCE, name=NAME, client=CLIENT, development=False, callback=None):
    basic = {
        "protocol": "openid-connect",
        "enabled": True,
        "publicClient": False,
        "clientAuthenticatorType": "client-secret",
        "standardFlowEnabled": False,
        "implicitFlowEnabled": False,
        "directAccessGrantsEnabled": False,
        "serviceAccountsEnabled": False,
    }
    mapper = {
        "name": "GCB audience",
        "protocol": "openid-connect",
        "protocolMapper": "oidc-audience-mapper",
        "config": {
            "included.client.audience": resource,
            "access.token.claim": "true",
            "introspection.token.claim": "true",
            "id.token.claim": "false",
        },
    }
    extra = ["workspace:write", "workspace:execute"] if development else []
    return {
        "realm": name,
        "id": keys["realm_id"],
        "enabled": True,
        "registrationAllowed": False,
        "bruteForceProtected": True,
        "accessTokenLifespan": 300,
        "ssoSessionIdleTimeout": 2592000,
        "ssoSessionMaxLifespan": 7776000,
        "sslRequired": "external",
        "roles": {"realm": [{"name": "offline_access"}]},
        "scopeMappings": [{"clientScope": "offline_access", "roles": ["offline_access"]}],
        "clientScopes": [
            *[{"name": scope, "protocol": "openid-connect", "attributes": {"include.in.token.scope": "true"}}
              for scope in extra],
            {
                "name": "offline_access",
                "protocol": "openid-connect",
                "attributes": {"include.in.token.scope": "true"},
            },
            {
                "name": SCOPE,
                "protocol": "openid-connect",
                "attributes": {"include.in.token.scope": "true"},
                "protocolMappers": [
                    mapper,
                    {
                        "name": "Owner subject",
                        "protocol": "openid-connect",
                        "protocolMapper": "oidc-sub-mapper",
                        "config": {"access.token.claim": "true", "introspection.token.claim": "true"},
                    },
                ],
            },
        ],
        "clients": [
            basic
            | {
                "clientId": resource,
                "secret": keys["introspection"],
                "attributes": {"resource_url": resource},
            },
            basic
            | {
                "clientId": client,
                "secret": keys["client_secret"],
                "standardFlowEnabled": True,
                "fullScopeAllowed": False,
                "attributes": {"pkce.code.challenge.method": "S256"},
                "redirectUris": [] if callback is None else [exact_callback(callback)],
                "defaultClientScopes": [SCOPE, *extra],
                "optionalClientScopes": ["offline_access"],
            },
        ],
        "users": [
            {
                "username": OWNER,
                "realmRoles": ["offline_access"],
                "id": keys["subject"],
                "enabled": True,
                "firstName": "GCB",
                "lastName": "Owner",
                "email": "owner@example.invalid",
                "emailVerified": True,
                "credentials": [{"type": "password", "value": keys["password"], "temporary": False}],
            },
        ],
    }


def exact_callback(uri):
    if not re.fullmatch(
        r"https://oauth-redirect(?:-sandbox|-test)?\.googleusercontent\.com/[ar]/[A-Za-z0-9._~-]+", uri
    ):
        raise ValueError(
            "Supply the complete app-specific Google /a/ or /r/ redirect URI, with no query or wildcard"
        )
    if urlsplit(uri).path.split("/")[-1] in (".", ".."):
        raise ValueError("Invalid Google redirect path")
    return uri
