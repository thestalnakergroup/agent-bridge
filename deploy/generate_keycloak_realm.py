#!/usr/bin/env python3
"""Generate a fresh, dedicated Keycloak realm import for Agent Bridge.

No network, Keycloak admin credentials, users, secrets, or live mutations.
This is not an in-place updater for an existing realm.
"""
from __future__ import annotations

import argparse
import json
import ipaddress
import re
from pathlib import Path
from urllib.parse import urlsplit

SCOPE = "bridge:access"
ROLE = "bridge-member"
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z")


def exact_https_url(value: str, *, origin_only: bool = False) -> str:
    if not value or any(c.isspace() or ord(c) < 33 for c in value):
        raise ValueError("URL contains whitespace or control characters")
    try:
        u = urlsplit(value)
        port = u.port
    except ValueError as exc:
        raise ValueError("Invalid URL") from exc
    if (
        u.scheme != "https"
        or not u.hostname
        or u.username is not None
        or u.password is not None
        or "#" in value
        or "?" in value
        or re.search(r"%2a|%5c|%00|%0[ad]", value, re.IGNORECASE)
        or "*" in value
        or "\\" in value
        or (port is not None and not 1 <= port <= 65535)
        or (origin_only and u.path not in ("", "/"))
        or (not origin_only and not u.path)
    ):
        raise ValueError("Expected an exact HTTPS URL with no credentials, wildcard, query or fragment")
    try:
        ipaddress.ip_address(u.hostname)
    except ValueError:
        if not re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9.-]*[a-zA-Z0-9])?", u.hostname) or ".." in u.hostname:
            raise ValueError("Expected a valid literal IP or DNS hostname") from None
    if origin_only:
        return f"https://{u.netloc}"
    return value


def client_config(client_id: str, redirect: str, *, public: bool) -> dict:
    if not NAME.fullmatch(client_id) or client_id in {
        "account", "account-console", "admin-cli", "broker", "realm-management",
        "security-admin-console",
    }:
        raise ValueError("Invalid or reserved client ID")
    redirect = exact_https_url(redirect)
    return {
        "clientId": client_id,
        "enabled": True,
        "protocol": "openid-connect",
        "publicClient": public,
        **({} if public else {"clientAuthenticatorType": "client-secret"}),
        "standardFlowEnabled": True,
        "implicitFlowEnabled": False,
        "directAccessGrantsEnabled": False,
        "serviceAccountsEnabled": False,
        "authorizationServicesEnabled": False,
        "fullScopeAllowed": False,
        "redirectUris": [redirect],
        "webOrigins": [],
        "defaultClientScopes": [SCOPE],
        "optionalClientScopes": [],
        "attributes": {
            "pkce.code.challenge.method": "S256",
            "access.token.header.type.rfc9068": "true",
            "access.token.signed.response.alg": "RS256",
            "access.token.lifespan": "300",
            "use.refresh.tokens": "true",
            "standard.token.exchange.enabled": "false",
            "oauth2.device.authorization.grant.enabled": "false",
            "oauth2.jwt.authorization.grant.enabled": "false",
            "oidc.ciba.grant.enabled": "false",
        },
    }


def realm_config(realm: str, origin: str, clients: list[tuple[str, str, bool]]) -> dict:
    if not NAME.fullmatch(realm) or realm.lower() == "master":
        raise ValueError("Use a valid, dedicated non-master realm name")
    if not 1 <= len(clients) <= 64:
        raise ValueError("One to 64 explicitly approved clients are required")
    ids = [i for i, _, _ in clients]
    if len(set(ids)) != len(ids):
        raise ValueError("Duplicate client ID")
    resource = exact_https_url(origin, origin_only=True) + "/mcp"
    resource_client = {
        "clientId": resource,
        "enabled": True,
        "protocol": "openid-connect",
        "bearerOnly": True,
        "publicClient": False,
        "standardFlowEnabled": False,
        "implicitFlowEnabled": False,
        "directAccessGrantsEnabled": False,
        "serviceAccountsEnabled": False,
        "authorizationServicesEnabled": False,
        "fullScopeAllowed": False,
        "redirectUris": [],
        "webOrigins": [],
        "defaultClientScopes": [],
        "optionalClientScopes": [],
        "attributes": {"resource_url": resource},
    }
    return {
        "realm": realm,
        "enabled": True,
        "sslRequired": "all",
        "registrationAllowed": False,
        "loginWithEmailAllowed": True,
        "duplicateEmailsAllowed": False,
        "bruteForceProtected": True,
        "accessTokenLifespan": 300,
        "roles": {"realm": [{"name": ROLE}]},
        "clientScopes": [{
            "name": SCOPE,
            "description": "Agent Bridge API access for explicitly approved members",
            "protocol": "openid-connect",
            "attributes": {"include.in.token.scope": "true", "display.on.consent.screen": "true"},
            "protocolMappers": [{
                "name": "bridge-resource-audience",
                "protocol": "openid-connect",
                "protocolMapper": "oidc-audience-mapper",
                "config": {
                    "included.client.audience": resource,
                    "access.token.claim": "true",
                    "id.token.claim": "false",
                },
            }],
        }],
        "scopeMappings": [{"clientScope": SCOPE, "roles": [ROLE]}],
        "clients": [resource_client, *[client_config(i, r, public=p) for i, r, p in clients]],
        "users": [],
    }


def parse_client(value: str, *, public: bool) -> tuple[str, str, bool]:
    identifier, separator, redirect = value.partition("=")
    if not separator:
        raise ValueError("Client must use CLIENT_ID=EXACT_HTTPS_CALLBACK")
    return identifier, redirect, public


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--realm", default="agent-bridge")
    parser.add_argument("--bridge-origin", required=True)
    parser.add_argument("--confidential-client", action="append", default=[])
    parser.add_argument("--public-client", action="append", default=[])
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    try:
        clients = [parse_client(v, public=False) for v in args.confidential_client]
        clients += [parse_client(v, public=True) for v in args.public_client]
        config = realm_config(args.realm, args.bridge_origin, clients)
        # Never overwrite an existing realm export. No generated secrets.
        with args.output.open("x", encoding="utf-8") as output:
            json.dump(config, output, indent=2)
            output.write("\n")
    except (ValueError, OSError) as exc:
        parser.error(str(exc))
    print("Generated fresh realm import. Review and test in an isolated Keycloak server before use.")


if __name__ == "__main__":
    main()
