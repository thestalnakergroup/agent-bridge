#!/usr/bin/env python3
"""Disposable real Keycloak authorization-code/S256/refresh probe.

This starts a fresh pinned stock Keycloak container and synthetic realm. It is
not a custom SPI, token mapper, production issuer, or host connector test.
Verified session contexts drive the separate B6 repository contract test.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
from html.parser import HTMLParser
import json
import os
import re
from pathlib import Path
import secrets
import shutil
import socket
import ssl
import subprocess
import tempfile
import time
from urllib.parse import parse_qs, urljoin, urlsplit
from uuid import uuid4

import httpx
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from generate_keycloak_realm import ROLE, SCOPE, realm_config

ROOT = Path(__file__).resolve().parents[1]
# Active immutable multi-architecture manifest for 26.8.4 from Quay tag API.
IMAGE = "quay.io/keycloak/keycloak:26.8.4@sha256:d6fa62cdbf02f731d58ecc23d26dc90d3696a7bd839d6452189ad19b454bb165"
CLIENT = "managed-probe-host"
RESOURCE = "https://bridge.example.invalid/mcp"
CALLBACK = "https://host.example.invalid/oauth/callback"
REALM = "agent-bridge-provider-probe"
USERNAME = "synthetic-probe-user"


class ProbeFailure(RuntimeError):
    """Value-free stage diagnostic; never echo tokens, forms or credentials."""


def check(condition, stage):
    if not condition:
        raise ProbeFailure(stage)


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def unb64(data):
    return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def exact_origin(url):
    x = urlsplit(url)
    return x.scheme, x.hostname, x.port


class Forms(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.forms = []
        self.current = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "form":
            self.current = {"action": attrs.get("action"), "method": attrs.get("method", "get").lower(),
                            "hidden": {}, "names": set()}
            self.forms.append(self.current)
        elif self.current is not None and tag in ("input", "button") and attrs.get("name"):
            name = attrs["name"]
            self.current["names"].add(name)
            if attrs.get("type") == "hidden":
                self.current["hidden"][name] = attrs.get("value", "")

    def handle_endtag(self, tag):
        if tag == "form":
            self.current = None


def provider_url(url, origin):
    p = urlsplit(url)
    check(exact_origin(url) == exact_origin(origin) and not p.username and not p.password and
          p.path.startswith(f"/realms/{REALM}/"), "redirect left pinned local realm")
    return url


def is_callback(url):
    a, b = urlsplit(url), urlsplit(CALLBACK)
    return (a.scheme, a.netloc, a.path) == (b.scheme,b.netloc,b.path)


def browser_code(browser, origin, auth_endpoint, password, *, require_consent=False,
                 bridge_choice=None, require_bridge_consent=False, expect_denied=False,
                 force_consent=False, on_stock_consent=None, allow_denied_after_hook=False):
    verifier = b64(secrets.token_bytes(48))
    challenge = b64(hashlib.sha256(verifier.encode()).digest())
    state, nonce = b64(secrets.token_bytes(24)), b64(secrets.token_bytes(24))
    response = browser.get(auth_endpoint, params={
        "response_type": "code", "client_id": CLIENT, "redirect_uri": CALLBACK,
        "scope": "openid " + SCOPE, "resource": RESOURCE,
        "state": state, "nonce": nonce,
        "code_challenge": challenge, "code_challenge_method": "S256",
        **({"prompt":"consent"} if force_consent else {}),
    })
    consent_seen = False
    bridge_seen = False
    hook_seen = False
    for _ in range(14):
        if response.is_redirect:
            target = urljoin(str(response.url), response.headers.get("location", ""))
            if is_callback(target):
                query = parse_qs(urlsplit(target).query)
                if allow_denied_after_hook and hook_seen and "error" in query and "code" not in query:
                    check(query.get("state")==[state],"denial state mismatch")
                    return None
                if expect_denied:
                    check(query.get("state") == [state] and "error" in query and "code" not in query,
                          "expected authorization denial")
                    check(not require_bridge_consent or bridge_seen,"denial did not exercise provider choice")
                    return None
                check(query.get("state") == [state] and "error" not in query and len(query.get("code", [])) == 1,
                      "authorization callback rejected")
                check(not require_consent or consent_seen, "initial stock provider consent form not shown")
                check(not require_bridge_consent or bridge_seen, "provider connection choice not shown")
                # Never fetch the external-looking synthetic callback. The
                # probe itself receives the code from the Location header.
                return {"code":query["code"][0], "verifier":verifier,
                        "challenge":challenge, "nonce":nonce,
                        "authorization_fixture_id":str(uuid4())}
            response = browser.get(provider_url(target, origin))
            continue
        if allow_denied_after_hook and hook_seen and response.status_code in (400,403):
            return None
        if expect_denied and response.status_code in (400, 403):
            check(not require_bridge_consent or bridge_seen,"denial did not exercise provider choice")
            return None
        check(response.status_code == 200, f"authorization form HTTP {response.status_code}")
        parser = Forms()
        parser.feed(response.text)
        login = next((f for f in parser.forms if {"username","password"} <= f["names"]), None)
        consent = next((f for f in parser.forms if "accept" in f["names"]), None)
        bridge = next((f for f in parser.forms if {"bridge_connection","bridge_accept"} <= f["names"]), None)
        if bridge:
            check(bridge_choice is not None and bridge["method"] == "post" and bridge["action"], "unexpected Bridge consent form")
            bridge_seen = True
            if not expect_denied:
                check(bridge_choice in response.text, "approved choice missing from provider form")
            response = browser.post(provider_url(urljoin(str(response.url),bridge["action"]),origin),
                data={**bridge["hidden"],"bridge_connection":bridge_choice,"bridge_accept":"yes"})
        elif login:
            check(login["method"] == "post" and login["action"], "unexpected login form")
            data = {**login["hidden"],"username":USERNAME,"password":password}
            response = browser.post(provider_url(urljoin(str(response.url),login["action"]),origin),data=data)
        elif consent:
            check(consent["method"] == "post" and consent["action"], "unexpected provider consent form")
            consent_seen = True
            if on_stock_consent is not None and not hook_seen:
                check(bridge_seen,"substitution must happen after Bridge confirmation")
                on_stock_consent(browser)
                hook_seen = True
            response = browser.post(provider_url(urljoin(str(response.url),consent["action"]),origin),
                                    data={**consent["hidden"],"accept":"yes"})
        else:
            raise ProbeFailure("unexpected provider form; no login/consent action")
    raise ProbeFailure("authorization exceeded redirect/form limit")


def code_exchange(browser, endpoint, auth, *, verifier=None, expect_success=True, allow_denied=False):
    response = browser.post(endpoint, data={
        "grant_type": "authorization_code","client_id": CLIENT,"redirect_uri": CALLBACK,
        "code": auth["code"],"code_verifier": auth["verifier"] if verifier is None else verifier,
        "resource": RESOURCE,
    })
    if allow_denied and response.status_code >= 400:
        check("access_token" not in response.json(),"denial returned access token")
        return None
    if not expect_success:
        check(response.status_code >= 400 and "access_token" not in response.json(),
              "invalid or reused authorization code unexpectedly produced access")
        return None
    check(response.status_code == 200, f"code exchange HTTP {response.status_code}")
    result=response.json()
    check(isinstance(result.get("access_token"),str) and isinstance(result.get("refresh_token"),str),
          "code exchange did not return access+refresh tokens")
    return result


def refresh(browser, endpoint, tokens, *, allow_denied=False):
    response=browser.post(endpoint,data={
        "grant_type":"refresh_token","client_id":CLIENT,"refresh_token":tokens["refresh_token"],"resource":RESOURCE,
    })
    if allow_denied and response.status_code >=400:
        check("access_token" not in response.json(),"failed refresh returned access")
        return None
    check(response.status_code==200,f"refresh HTTP {response.status_code}")
    result=response.json()
    check(isinstance(result.get("access_token"),str),"refresh missing access token")
    return result


def unique_object(pairs):
    result={}
    for k,v in pairs:
        check(k not in result,"duplicate JWT JSON field")
        result[k]=v
    return result


def verify_access(token, keys, issuer):
    """Verify stock provider's actual signed access token, not an ID token."""
    parts=token.split(".")
    check(len(parts)==3 and len(token)<=16*1024,"invalid access JWT structure")
    try:
        header=json.loads(unb64(parts[0]),object_pairs_hook=unique_object)
        payload=json.loads(unb64(parts[1]),object_pairs_hook=unique_object)
        check(header.get("alg")=="RS256" and isinstance(header.get("kid"),str)
              and not any(k in header for k in ("jku","jwk","x5u","x5c","crit")),"unexpected access signing header")
        matching=[k for k in keys["keys"] if k.get("kid")==header["kid"] and k.get("kty")=="RSA"]
        check(len(matching)==1,"provider signing key missing/ambiguous")
        key=matching[0]
        public=rsa.RSAPublicNumbers(int.from_bytes(unb64(key["e"]),"big"),int.from_bytes(unb64(key["n"]),"big")).public_key()
        check(public.key_size>=2048,"provider key too short")
        public.verify(unb64(parts[2]),(parts[0]+"."+parts[1]).encode(),padding.PKCS1v15(),hashes.SHA256())
    except ProbeFailure:
        raise
    except Exception:
        raise ProbeFailure("provider signature/claims verification failed") from None
    audience=payload.get("aud")
    audience=[audience] if isinstance(audience,str) else audience
    now=int(time.time())
    checks={
        "issuer":payload.get("iss")==issuer,
        "subject":isinstance(payload.get("sub"),str) and bool(payload["sub"]),
        "sid":isinstance(payload.get("sid"),str) and bool(payload["sid"]),
        "resource":isinstance(audience,list) and RESOURCE in audience,
        "client":payload.get("client_id",payload.get("azp"))==CLIENT,
        "actual_authorized_party":payload.get("azp")==CLIENT,
        "time":isinstance(payload.get("iat"),int) and isinstance(payload.get("exp"),int)
            and payload["iat"]<=now<payload["exp"] and payload["exp"]-payload["iat"]<=300,
        "scope":isinstance(payload.get("scope"),str) and "bridge:access" in payload["scope"].split(),
    }
    if not all(checks.values()):
        print("Signed provider profile checks (booleans only): "+json.dumps(checks,sort_keys=True),flush=True)
        raise ProbeFailure("signed issuer/subject/session/client/resource/time/scope incompatible")
    profile={"at_jwt":header.get("typ","").lower() in ("at+jwt","application/at+jwt"),
             "exact_audience":audience==[RESOURCE],
             "client_id_claim":payload.get("client_id")==CLIENT}
    session={"issuer":issuer,"subject":payload["sub"],"client_id":CLIENT,"resource":RESOURCE,"session_id":payload["sid"]}
    return session,profile


def config_realm(password):
    config=realm_config(REALM,RESOURCE.removesuffix("/mcp"),[(CLIENT,CALLBACK,True)])
    config["users"]=[{"username":USERNAME,"enabled":True,"emailVerified":True,"firstName":"Synthetic",
                      "lastName":"Probe","email":"synthetic@example.invalid","realmRoles":[ROLE],
                      "credentials":[{"type":"password","value":password,"temporary":False}]}]
    config["revokeRefreshToken"]=True
    config["refreshTokenMaxReuse"]=0
    probe=next(c for c in config["clients"] if c["clientId"]==CLIENT)
    probe["consentRequired"]=True
    # Keep the provider's built-in subject/auth-time protocol mappers, not a
    # custom user profile mapper or synthetic connection/grant claim.
    probe["defaultClientScopes"]=["basic",SCOPE]
    # Imported realms may lack the generated basic subject mapper, and
    # resource-indicator scope filtering can exclude a scope-only mapper.
    # Configure the provider's built-ins directly on this ONE synthetic
    # registered OAuth client. No user attribute/session selector mapping.
    probe["protocolMappers"]=[
        {"name":"probe-authenticated-subject","protocol":"openid-connect","protocolMapper":"oidc-sub-mapper",
         "config":{"access.token.claim":"true","introspection.token.claim":"true"}},
        {"name":"probe-resource-audience","protocol":"openid-connect","protocolMapper":"oidc-audience-mapper",
         "config":{"included.client.audience":RESOURCE,"access.token.claim":"true","id.token.claim":"false"}},
        {"name":"probe-fixed-client-id","protocol":"openid-connect","protocolMapper":"oidc-hardcoded-claim-mapper",
         "config":{"claim.name":"client_id","claim.value":CLIENT,"jsonType.label":"String",
                   "access.token.claim":"true","id.token.claim":"false","userinfo.token.claim":"false"}},
    ]
    # Keep below the verifier's maximum even at a second-boundary rounding.
    probe["attributes"]["access.token.lifespan"]="240"
    config["accessTokenLifespan"]=240
    return config


def run_probe():
    check(shutil.which("docker") and shutil.which("openssl") and shutil.which("cargo"),
          "requires Docker, OpenSSL and Rust in isolated test environment")
    db=urlsplit(os.environ.get("BRIDGE_TEST_DATABASE_URL",""))
    check(db.scheme=="postgresql" and db.hostname=="127.0.0.1" and db.username=="bridge_test"
          and db.path=="/postgres" and db.query=="sslmode=disable" and not db.fragment and db.port,
          "disposable PG17 test database required")
    password=secrets.token_urlsafe(32)
    container="bridge-provider-probe-"+uuid4().hex
    port=free_port()
    origin=f"https://127.0.0.1:{port}"
    issuer=f"{origin}/realms/{REALM}"
    with tempfile.TemporaryDirectory(prefix="bridge-keycloak-probe-") as tmp:
        path=Path(tmp)
        realm=path/f"{REALM}-realm.json"
        realm.write_text(json.dumps(config_realm(password)))
        realm.chmod(0o644) # synthetic file, private temp directory, read-only container mount
        cert,key=path/"tls.crt",path/"tls.key"
        generated=subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1",
            "-subj","/CN=bridge-provider-probe","-addext","subjectAltName=IP:127.0.0.1",
            "-keyout",str(key),"-out",str(cert)],capture_output=True)
        check(generated.returncode==0,"synthetic TLS generation failed")
        cert.chmod(0o644)
        key.chmod(0o644) # ephemeral synthetic key, private host directory
        command=["docker","run","-d","--rm","--name",container,
                 "-p",f"127.0.0.1:{port}:8443","-v",f"{realm}:/opt/keycloak/data/import/{REALM}-realm.json:ro",
                 "-v",f"{cert}:/tmp/probe-tls.crt:ro","-v",f"{key}:/tmp/probe-tls.key:ro",
                 IMAGE,"start-dev","--import-realm","--http-enabled=false","--https-certificate-file=/tmp/probe-tls.crt",
                 "--https-certificate-key-file=/tmp/probe-tls.key",f"--hostname={origin}","--features=resource-indicators"]
        try:
            started=subprocess.run(command,capture_output=True,timeout=300)
            check(started.returncode==0,"pinned Keycloak container failed to start")
            tls=ssl.create_default_context(cafile=str(cert))
            with httpx.Client(verify=tls,trust_env=False,follow_redirects=False,timeout=10) as discovery:
                document=None
                for _ in range(180):
                    try:
                        result=discovery.get(issuer+"/.well-known/openid-configuration")
                        if result.status_code==200:
                            document=result.json()
                            break
                    except httpx.TransportError:
                        pass
                    time.sleep(1)
                if document is None:
                    # Startup-only diagnostics, with fixture password and token-
                    # shaped data redacted. Never dump login/token responses.
                    logs=subprocess.run(["docker","logs","--tail","30",container],capture_output=True,text=True,timeout=15)
                    diagnostic=(logs.stdout+logs.stderr).replace(password,"[redacted]")
                    diagnostic=re.sub(r"[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{15,}","[redacted]",diagnostic)
                    print(diagnostic,flush=True)
                check(document is not None and document.get("issuer")==issuer,"disposable realm discovery not ready")
                auth=provider_url(document["authorization_endpoint"],origin)
                token_endpoint=provider_url(document["token_endpoint"],origin)
                jwks=discovery.get(provider_url(document["jwks_uri"],origin))
                check(jwks.status_code==200,"realm JWKS unavailable")
                keys=jwks.json()
            print("Provider ready: pinned Keycloak 26.8.4, isolated TLS realm",flush=True)
            with httpx.Client(verify=tls,trust_env=False,follow_redirects=False,timeout=15) as a, \
                 httpx.Client(verify=tls,trust_env=False,follow_redirects=False,timeout=15) as b, \
                 httpx.Client(verify=tls,trust_env=False,follow_redirects=False,timeout=15) as negative:
                auth_a=browser_code(a,origin,auth,password,require_consent=True)
                tokens_a=code_exchange(a,token_endpoint,auth_a)
                first,profile_a=verify_access(tokens_a["access_token"],keys,issuer)
                refreshed_a=refresh(a,token_endpoint,tokens_a)
                first_refresh,profile_ar=verify_access(refreshed_a["access_token"],keys,issuer)
                check(first==first_refresh,"refresh changed first verified session context")
                print("Actual authorization code + S256 PKCE + stock provider consent + refresh passed",flush=True)

                auth_b=browser_code(b,origin,auth,password)
                tokens_b=code_exchange(b,token_endpoint,auth_b)
                second,profile_b=verify_access(tokens_b["access_token"],keys,issuer)
                check(first["subject"]==second["subject"] and first["session_id"]!=second["session_id"],
                      "independent cookie sessions did not yield distinct signed provider sessions")
                refreshed_b=refresh(b,token_endpoint,tokens_b)
                second_refresh,profile_br=verify_access(refreshed_b["access_token"],keys,issuer)
                check(second==second_refresh,"refresh changed second verified session context")
                print("Distinct cookie-separated sessions share subject/client, retain different signed sid on actual refresh",flush=True)

                auth_again=browser_code(a,origin,auth,password)
                again_tokens=code_exchange(a,token_endpoint,auth_again)
                again,profile_ag=verify_access(again_tokens["access_token"],keys,issuer)
                reused=again["session_id"]==first["session_id"]
                check(again["subject"]==first["subject"],"same browser changed subject")
                print(f"Same-browser reauthorization reused original sid: {str(reused).lower()}",flush=True)
                # Provider may invalidate older refresh after reauthorization;
                # if accepted, it must never silently change session identity.
                retained=refresh(a,token_endpoint,{"refresh_token":refreshed_a.get("refresh_token",tokens_a["refresh_token"])},allow_denied=True)
                profiles=[profile_a,profile_ar,profile_b,profile_br,profile_ag]
                if retained:
                    old_refresh,profile_old=verify_access(retained["access_token"],keys,issuer)
                    check(old_refresh==first,"old refresh switched verified session")
                    profiles.append(profile_old)
                print(f"Previous refresh after same-browser reauthorization: {'stable' if retained else 'denied'}",flush=True)

                bad=browser_code(negative,origin,auth,password)
                code_exchange(negative,token_endpoint,bad,verifier=b64(secrets.token_bytes(48)),expect_success=False)
                replay=browser_code(negative,origin,auth,password)
                code_exchange(negative,token_endpoint,replay)
                code_exchange(negative,token_endpoint,replay,expect_success=False)
                print("Wrong PKCE verifier and authorization-code replay rejected",flush=True)

                # Only verified context, not tokens/codes/passwords, leaves the
                # Python probe. Authorization fixture IDs stand in for the
                # provider-internal auth transaction; this is NOT an SPI.
                evidence={"first":first,"first_refresh":first_refresh,"second":second,"second_refresh":second_refresh,
                    "same_browser":again,"first_pkce_challenge":auth_a["challenge"],"second_pkce_challenge":auth_b["challenge"],
                    "first_authorization_fixture":auth_a["authorization_fixture_id"],
                    "second_authorization_fixture":auth_b["authorization_fixture_id"],"callback":CALLBACK}
                context=path/"verified-context.json"
                context.write_text(json.dumps(evidence))
                context.chmod(0o600)
                env={**os.environ,"BRIDGE_PROVIDER_PROBE_CONTEXT_FILE":str(context)}
                contract=subprocess.run(["cargo","test","--locked","--test","provider_probe","--","--ignored","--nocapture"],cwd=ROOT,env=env)
                check(contract.returncode==0,"actual session context failed B6 grant binding contract")
                aggregate={k:all(p[k] for p in profiles) for k in profile_a}
                print("Strict Bridge access-token profile flags: "+json.dumps(aggregate,sort_keys=True),flush=True)
                check(all(aggregate.values()),"actual provider token profile incompatible with strict managed verifier")
                print("Stock Keycloak provider session probe passed; no custom grant mapper or actual host integration tested",flush=True)
        finally:
            subprocess.run(["docker","rm","-f",container],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--confirm-disposable",action="store_true",required=True,
                        help="Start only fresh synthetic Keycloak and disposable PostgreSQL fixtures")
    parser.parse_args()
    try:
        run_probe()
    except ProbeFailure as e:
        raise SystemExit("PROBE BLOCKED: "+str(e)) from None
    except Exception as e:
        raise SystemExit("PROBE BLOCKED: "+type(e).__name__) from None


if __name__=="__main__":
    main()
