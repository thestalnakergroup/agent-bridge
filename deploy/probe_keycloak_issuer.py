#!/usr/bin/env python3
"""Opt-in two-stage issuer SPI lab. No real host, realm, or credentials."""
from __future__ import annotations
import argparse
import html
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import ssl
import subprocess
import tempfile
import threading
import time
from urllib.parse import parse_qs
from uuid import uuid4

import httpx
from probe_keycloak_sessions import (
    CALLBACK, CLIENT, IMAGE, REALM, RESOURCE, ROOT, ProbeFailure, b64,
    browser_code, check, code_exchange, config_realm, free_port, provider_url,
    refresh, unb64, verify_access,
)

class Lab:
    def __init__(self, issuer, subject):
        self.context={"issuer":issuer,"subject":subject,"client_id":CLIENT,
                      "resource":RESOURCE,"session_id":"fixture-bootstrap"}
        self.secret=secrets.token_urlsafe(48)
        self.env={**os.environ,"BRIDGE_ISSUER_PROBE_CONFIRM":"disposable",
                  "BRIDGE_ISSUER_PROBE_DB":"issuer_probe_"+uuid4().hex}
        self.sessions={}
        self.lookup_denials=[] # synthetic in-memory evidence, never logged by value
        self.lock=threading.Lock()
        self.options=self.call("create",self.context)

    def call(self,op,context,**fields):
        cmd=[str(ROOT/"target/debug/agent-bridge-issuer-probe")]
        r=subprocess.run(cmd,input=json.dumps({"op":op,"context":context,**fields}),
                         text=True,capture_output=True,env=self.env,timeout=10)
        if r.returncode:
            raise ProbeFailure("authoritative issuer operation denied")
        return json.loads(r.stdout)

    def start_consent(self,token,keys,issuer,auth):
        # The host backend owns the token, verifies its signature and exact
        # profile, and never sends it or its context to the consent browser.
        context, profile=verify_access(token,keys,issuer)
        check(all(profile.values()),"enrollment token profile invalid")
        check(not claims(token),"initial enrollment token contained data grants")
        flow={"auth_id":auth["authorization_fixture_id"],"challenge":auth["challenge"]}
        offer=self.call("begin",context,**flow)
        key=secrets.token_urlsafe(32)
        with self.lock:
            self.sessions[key]=(context,flow,offer,secrets.token_urlsafe(32))
        return key

    def find(self,key):
        with self.lock:
            return self.sessions.get(key)

    def consume(self,key,csrf,selected):
        with self.lock:
            transaction=self.sessions.get(key)
            if not transaction or not secrets.compare_digest(transaction[3],csrf):
                raise ProbeFailure("invalid browser consent")
            context,flow,offer,_=transaction
            # Browser only supplies locator; backend revalidates selected
            # connection against B6 choice snapshot and authenticated identity.
            result=self.call("confirm",context,**flow,id=offer["id"],code=offer["code"],selected=selected)
            del self.sessions[key]
            return result

def claims(token):
    p=json.loads(unb64(token.split(".")[1]))
    result={k:p[k] for k in ("bridge_grant_id","bridge_connection_id") if k in p}
    check(len(result) in (0,2),"partial grant")
    return result

def handler(lab):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args): pass
        def send(self,status,body=b"",content_type="application/json"):
            self.send_response(status)
            self.send_header("Content-Type",content_type)
            self.send_header("Cache-Control","no-store")
            self.send_header("Content-Security-Policy","default-src 'none'; form-action 'self'; frame-ancestors 'none'")
            self.send_header("Content-Length",str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        def cookie(self):
            raw=self.headers.get("Cookie","")
            return raw.removeprefix("consent=") if raw.startswith("consent=") and ";" not in raw else ""
        def do_GET(self):
            txn=lab.find(self.cookie())
            if self.path!="/consent" or not txn:
                return self.send(403)
            _,_,offer,csrf=txn
            options="".join(f'<label><input type="radio" name="connection" value="{html.escape(o["connection"])}" required>{html.escape(o["alias"])}</label>' for o in offer["choices"])
            page=f'<form method="post" action="/consent"><input type="hidden" name="csrf" value="{html.escape(csrf)}">{options}<button type="submit">Connect assistant</button></form>'
            self.send(200,page.encode(),"text/html; charset=utf-8")
        def do_POST(self):
            try:
                size=int(self.headers.get("Content-Length","0"))
                check(0<size<8192,"body size")
                body=self.rfile.read(size)
                if self.path=="/lookup":
                    check(secrets.compare_digest(self.headers.get("Authorization",""),"Bearer "+lab.secret),"fixture service auth")
                    ctx=json.loads(body)
                    challenge=ctx.pop("challenge",None)
                    check(set(ctx)==set(lab.context) and all(ctx[k]==lab.context[k] for k in ("issuer","subject","client_id","resource")),"unexpected verified context")
                    try:
                        result=lab.call("lookup",ctx,**({"challenge":challenge} if challenge is not None else {}))
                    except ProbeFailure:
                        with lab.lock:
                            lab.lookup_denials.append((ctx["session_id"],challenge))
                        raise
                    if result is None:
                        return self.send(204)
                elif self.path in ("/begin","/confirm"):
                    check(secrets.compare_digest(self.headers.get("Authorization",""),"Bearer "+lab.secret),"fixture service auth")
                    fields=json.loads(body);ctx=fields.pop("context")
                    check(set(ctx)==set(lab.context) and all(ctx[k]==lab.context[k] for k in ("issuer","subject","client_id","resource")),"unexpected verified context")
                    check(fields.pop("redirect")==CALLBACK,"unexpected redirect")
                    required={"auth_id","challenge"} | ({"id","code","selected"} if self.path=="/confirm" else set())
                    check(set(fields)==required,"unexpected provider payload")
                    result=lab.call(self.path[1:],ctx,**fields)
                elif self.path=="/consent":
                    check(self.headers.get("Origin")==f"http://127.0.0.1:{self.server.server_port}","same origin required")
                    values=parse_qs(body.decode(),strict_parsing=True)
                    check(set(values)=={"csrf","connection"} and all(len(v)==1 for v in values.values()),"invalid form")
                    result=lab.consume(self.cookie(),values["csrf"][0],values["connection"][0])
                else:
                    return self.send(404)
                self.send(200,json.dumps(result).encode())
            except Exception:
                self.send(403)
    return Handler

def verify_bound(token,keys,issuer,context,expected):
    actual, profile=verify_access(token,keys,issuer)
    check(actual==context and all(profile.values()),"bound token context changed")
    selected=claims(token)
    check(selected=={"bridge_grant_id":expected["grant_id"],"bridge_connection_id":expected["connection_id"]},
          "signed mapper grant mismatch")
    return selected

def consent(lab,browser,local,token,keys,issuer,auth,selected):
    # Account-first selection page is accessed in its own authenticated
    # fixture browser session. Browser receives no OAuth token or secret.
    key=lab.start_consent(token,keys,issuer,auth)
    browser.cookies.set("consent",key,domain="127.0.0.1",path="/consent")
    page=browser.get(local+"/consent")
    check(page.status_code==200 and selected in page.text,"explicit selection not displayed")
    from probe_keycloak_sessions import Forms
    form=Forms();form.feed(page.text)
    csrf=form.forms[0]["hidden"]["csrf"]
    endpoint=local+"/consent"
    hdr={"Origin":local}
    check(browser.post(endpoint,data={"csrf":"wrong","connection":selected},headers=hdr).status_code==403,
          "bad CSRF accepted")
    check(browser.post(endpoint,data={"csrf":csrf,"connection":str(uuid4())},headers=hdr).status_code==403,
          "foreign option accepted")
    posted=browser.post(endpoint,data={"csrf":csrf,"connection":selected},headers=hdr)
    check(posted.status_code==200,"explicit consent denied")
    check(browser.post(endpoint,data={"csrf":csrf,"connection":selected},headers=hdr).status_code==403,
          "consent replay accepted")
    return posted.json()

def run(one_step=False, mcp_enabled=False):
    jar=ROOT/"lab/keycloak-issuer/target/bridge-issuer-probe-0.1.0.jar"
    check(jar.is_file(),"compiled pinned Keycloak mapper required")
    port=free_port()
    origin=f"https://127.0.0.1:{port}"
    issuer=f"{origin}/realms/{REALM}"
    subject=str(uuid4()); password=secrets.token_urlsafe(32)
    lab=Lab(issuer,subject)
    server=ThreadingHTTPServer(("127.0.0.1",0),handler(lab))
    thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
    local=f"http://127.0.0.1:{server.server_port}"
    container="bridge-issuer-spi-"+uuid4().hex
    try:
        with tempfile.TemporaryDirectory(prefix="bridge-issuer-spi-") as tmp:
            path=Path(tmp); realm=path/f"{REALM}-realm.json"
            config=config_realm(password)
            config["users"][0]["id"]=subject
            client=next(c for c in config["clients"] if c["clientId"]==CLIENT)
            client["protocolMappers"].append({"name":"disposable-grant","protocol":"openid-connect",
                "protocolMapper":"bridge-lab-grant-mapper","config":{"access.token.claim":"true"}})
            if one_step:
                config["requiredActions"]=[{"alias":"bridge-lab-consent","name":"Bridge lab connection consent",
                    "providerId":"bridge-lab-consent","enabled":True,"defaultAction":False,"priority":10,"config":{}}]
            realm.write_text(json.dumps(config));realm.chmod(0o644)
            cert,key=path/"tls.crt",path/"tls.key"
            generated=subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1",
                "-subj","/CN=bridge-issuer-spi","-addext","subjectAltName=IP:127.0.0.1",
                "-keyout",str(key),"-out",str(cert)],capture_output=True)
            check(generated.returncode==0,"TLS generation failed")
            cert.chmod(0o644);key.chmod(0o644)
            # Linux CI host networking, both Keycloak and fixture bound to loopback.
            env={**os.environ,"BRIDGE_LAB_LOOKUP_URL":local+"/lookup","BRIDGE_LAB_LOOKUP_SECRET":lab.secret,"BRIDGE_LAB_ONE_STEP":"true" if one_step else "false"}
            cmd=["docker","run","-d","--rm","--name",container,"--network","host",
                 "-e","BRIDGE_LAB_LOOKUP_URL","-e","BRIDGE_LAB_LOOKUP_SECRET","-e","BRIDGE_LAB_ONE_STEP",
                 "-v",f"{realm}:/opt/keycloak/data/import/{REALM}-realm.json:ro",
                 "-v",f"{jar}:/opt/keycloak/providers/bridge-issuer-probe.jar:ro",
                 "-v",f"{cert}:/tmp/probe.crt:ro","-v",f"{key}:/tmp/probe.key:ro",
                 IMAGE,"start-dev","--import-realm","--http-enabled=false","--http-host=127.0.0.1",
                 f"--https-port={port}","--https-certificate-file=/tmp/probe.crt",
                 "--https-certificate-key-file=/tmp/probe.key",f"--hostname={origin}","--features=resource-indicators"]
            check(subprocess.run(cmd,env=env,capture_output=True,timeout=300).returncode==0,"provider start failed")
            tls=ssl.create_default_context(cafile=str(cert))
            with httpx.Client(verify=tls,trust_env=False,follow_redirects=False,timeout=15) as a, \
                 httpx.Client(verify=tls,trust_env=False,follow_redirects=False,timeout=15) as b:
                doc=None
                for _ in range(180):
                    try:
                        res=a.get(issuer+"/.well-known/openid-configuration")
                        if res.status_code==200: doc=res.json();break
                    except httpx.TransportError: pass
                    time.sleep(1)
                check(doc and doc["issuer"]==issuer,"provider discovery failed")
                auth=provider_url(doc["authorization_endpoint"],origin)
                exchange=provider_url(doc["token_endpoint"],origin)
                keys=a.get(provider_url(doc["jwks_uri"],origin)).json()
                if one_step:
                    if mcp_enabled:
                        from probe_managed_mcp import managed_mcp
                        with managed_mcp(lab,path,issuer,keys) as mcp:
                            run_one_step(lab,a,b,origin,auth,exchange,password,keys,issuer,tls,mcp)
                    else:
                        run_one_step(lab,a,b,origin,auth,exchange,password,keys,issuer,tls)
                    return
                first=browser_code(a,origin,auth,password,require_consent=True)
                ta=code_exchange(a,exchange,first)
                context_a,_=verify_access(ta["access_token"],keys,issuer)
                check(context_a["subject"]==subject and not claims(ta["access_token"]),"initial token not enrollment-only")
                if mcp_enabled:
                    from probe_managed_mcp import managed_mcp
                    with managed_mcp(lab,path,issuer,keys) as mcp:
                        mcp.initialize(ta["access_token"],denied=True)
                        mcp.initialize(None,denied=True)
                        print("Actual provider enrollment-only and absent tokens denied MCP handshake",flush=True)
                try: lab.call("read",context_a)
                except ProbeFailure: pass
                else: raise ProbeFailure("enrollment token authorized managed data")
                grant_a=consent(lab,a,local,ta["access_token"],keys,issuer,first,lab.options[0]["connection"])
                ra=refresh(a,exchange,ta)
                verify_bound(ra["access_token"],keys,issuer,context_a,grant_a)
                lab.call("read",context_a,selected=grant_a["connection_id"],grant=grant_a["grant_id"])
                print("Actual signed Bridge claims after real OAuth+PKCE, explicit consent and refresh",flush=True)
                second=browser_code(b,origin,auth,password)
                tb=code_exchange(b,exchange,second)
                context_b,_=verify_access(tb["access_token"],keys,issuer)
                check(context_a["session_id"]!=context_b["session_id"] and not claims(tb["access_token"]),"sessions not isolated")
                grant_b=consent(lab,b,local,tb["access_token"],keys,issuer,second,lab.options[1]["connection"])
                rb=refresh(b,exchange,tb)
                verify_bound(rb["access_token"],keys,issuer,context_b,grant_b)
                again=browser_code(a,origin,auth,password)
                same=code_exchange(a,exchange,again)
                verify_bound(same["access_token"],keys,issuer,context_a,grant_a)
                try: lab.call("begin",context_a,auth_id=again["authorization_fixture_id"],challenge=again["challenge"])
                except ProbeFailure: pass
                else: raise ProbeFailure("same session could rebind")
                # Older refresh may be denied by Keycloak rotation; if accepted
                # it must retain exactly the original grant.
                old=refresh(a,exchange,ra,allow_denied=True)
                if old: verify_bound(old["access_token"],keys,issuer,context_a,grant_a)
                lab.call("revoke",context_a,workspace=lab.options[0]["workspace"],grant=grant_a["grant_id"])
                check(refresh(a,exchange,same,allow_denied=True) is None,"revoked token refreshed")
                try: lab.call("read",context_a,selected=grant_a["connection_id"],grant=grant_a["grant_id"])
                except ProbeFailure: pass
                else: raise ProbeFailure("revoked data grant accepted")
                verify_bound(refresh(b,exchange,rb)["access_token"],keys,issuer,context_b,grant_b)
                print("Independent session grants stayed fixed; revoked refresh and data denied",flush=True)
    finally:
        subprocess.run(["docker","rm","-f",container],capture_output=True,timeout=30)
        server.shutdown();server.server_close();thread.join()
        lab.call("drop",lab.context)

def run_one_step(lab,a,b,origin,auth,exchange,password,keys,issuer,tls,mcp=None):
    # One explicit provider-owned form, then real code exchange already has
    # signed Bridge selectors. No enrollment token or host-side consent step.
    first=browser_code(a,origin,auth,password,require_consent=True,
        bridge_choice=lab.options[0]["connection"],require_bridge_consent=True)
    ta=code_exchange(a,exchange,first)
    context_a,profile=verify_access(ta["access_token"],keys,issuer)
    check(all(profile.values()),"first code profile invalid")
    grant_a=lab.call("lookup",context_a)
    check(grant_a and grant_a["connection_id"]==lab.options[0]["connection"],"provider first code selected wrong connection")
    verify_bound(ta["access_token"],keys,issuer,context_a,grant_a)
    lab.call("read",context_a,selected=grant_a["connection_id"],grant=grant_a["grant_id"])
    ra=refresh(a,exchange,ta);verify_bound(ra["access_token"],keys,issuer,context_a,grant_a)
    print("FIRST real authorization-code exchange signed exact Bridge grant following provider-owned consent",flush=True)
    second=browser_code(b,origin,auth,password,bridge_choice=lab.options[1]["connection"],require_bridge_consent=True)
    tb=code_exchange(b,exchange,second)
    context_b,_=verify_access(tb["access_token"],keys,issuer)
    check(context_b["session_id"]!=context_a["session_id"],"provider sessions collapsed")
    grant_b=lab.call("lookup",context_b)
    check(grant_b and grant_b["connection_id"]==lab.options[1]["connection"],"second selection wrong")
    verify_bound(tb["access_token"],keys,issuer,context_b,grant_b)
    rb=refresh(b,exchange,tb);verify_bound(rb["access_token"],keys,issuer,context_b,grant_b)
    if mcp is not None:
        from probe_managed_mcp import exchange_tasks
        with httpx.Client(verify=tls,trust_env=False,follow_redirects=False,timeout=15) as peer:
            pa=browser_code(peer,origin,auth,password,bridge_choice=lab.options[2]["connection"],require_bridge_consent=True)
            pt=code_exchange(peer,exchange,pa)
            pc,_=verify_access(pt["access_token"],keys,issuer)
            pg=lab.call("lookup",pc,challenge=pa["challenge"])
            verify_bound(pt["access_token"],keys,issuer,pc,pg)
            exchange_tasks(mcp,ta["access_token"],pt["access_token"],tb["access_token"],
                           grant_a["connection_id"],pg["connection_id"],grant_b["connection_id"])
            check(mcp.call(ra["access_token"],"whoami")["connection_id"]==grant_a["connection_id"],"refresh MCP identity changed")
    check(lab.call("lookup",context_a,challenge=first["challenge"])==grant_a,"code-specific valid binding denied")
    try: lab.call("lookup",context_b,challenge=first["challenge"])
    except ProbeFailure: pass
    else: raise ProbeFailure("wrong authorization challenge admitted another active session")
    # No repeat of a challenge for another authorization, even when both
    # accounts/connection choices would otherwise independently be valid.
    fresh={**context_a,"session_id":str(uuid4())}
    try: lab.call("begin",fresh,auth_id=str(uuid4()),challenge=first["challenge"])
    except ProbeFailure: pass
    else: raise ProbeFailure("historical challenge reused across sessions")
    print("Authoritative code-specific challenge mismatch and cross-session challenge reuse denied",flush=True)

    # Deliberately substitute B's existing identity cookie into fresh C
    # after C's provider choice succeeded but before final stock consent.
    # Provider might reject the changed cookie, preserve C's original
    # session, or attach B; the last case MUST be denied at code mapping.
    import copy
    attempted=[]
    def substitute(browser):
        for cookie in b.cookies.jar:
            if cookie.name in ("KEYCLOAK_IDENTITY","KEYCLOAK_SESSION"):
                browser.cookies.jar.set_cookie(copy.copy(cookie))
                attempted.append(cookie.name)
        check("KEYCLOAK_IDENTITY" in attempted,"existing verified identity cookie missing")
    with httpx.Client(verify=tls,trust_env=False,follow_redirects=False,timeout=15) as c:
        race=browser_code(c,origin,auth,password,bridge_choice=lab.options[0]["connection"],
            require_bridge_consent=True,force_consent=True,on_stock_consent=substitute,
            allow_denied_after_hook=True)
        check(bool(attempted),"cookie substitution not exercised")
        if race is None:
            print("Cookie substitution at final consent rejected by provider",flush=True)
        else:
            swapped=code_exchange(c,exchange,race,allow_denied=True)
            if swapped is None:
                with lab.lock:
                    reached=(context_b["session_id"],race["challenge"]) in lab.lookup_denials
                print("Cookie substitution after consent denied at code exchange; substituted final session reached authoritative mapper denial: "+str(reached).lower(),flush=True)
            else:
                rc,_=verify_access(swapped["access_token"],keys,issuer)
                gc=lab.call("lookup",rc,challenge=race["challenge"])
                check(rc["session_id"] not in (context_a["session_id"],context_b["session_id"])
                    and gc["connection_id"]==lab.options[0]["connection"],"cookie substitution misbound existing grant")
                verify_bound(swapped["access_token"],keys,issuer,rc,gc)
                print("Provider preserved original newly consented session despite cookie substitution",flush=True)
    browser_code(a,origin,auth,password,bridge_choice=lab.options[1]["connection"],expect_denied=True)
    old=refresh(a,exchange,ra);verify_bound(old["access_token"],keys,issuer,context_a,grant_a)
    with httpx.Client(verify=tls,trust_env=False,follow_redirects=False,timeout=15) as negative:
        browser_code(negative,origin,auth,password,bridge_choice=str(uuid4()),require_bridge_consent=True,expect_denied=True)
    with httpx.Client(verify=tls,trust_env=False,follow_redirects=False,timeout=15) as negative:
        bad=browser_code(negative,origin,auth,password,bridge_choice=lab.options[0]["connection"],require_bridge_consent=True)
        code_exchange(negative,exchange,bad,verifier=b64(secrets.token_bytes(48)),expect_success=False)
    lab.call("revoke",context_a,workspace=lab.options[0]["workspace"],grant=grant_a["grant_id"])
    check(refresh(a,exchange,old,allow_denied=True) is None,"revoked token refreshed")
    if mcp is not None:
        mcp.initialize(old["access_token"],denied=True)
        mcp.call(old["access_token"],"whoami",denied=True)
        check(mcp.call(rb["access_token"],"whoami")["connection_id"]==grant_b["connection_id"],"unrelated MCP peer revoked")
        print("Already issued revoked token denied MCP initialize/tool; unrelated MCP grant retained",flush=True)
    try: lab.call("read",context_a,selected=grant_a["connection_id"],grant=grant_a["grant_id"])
    except ProbeFailure: pass
    else: raise ProbeFailure("revoked grant accessible")
    verify_bound(refresh(b,exchange,rb)["access_token"],keys,issuer,context_b,grant_b)
    print("One-step distinct grants, attempted SSO switch denied, old refresh stable, foreign selection and bad PKCE denied, revoke isolated",flush=True)


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--confirm-disposable",action="store_true",required=True)
    parser.add_argument("--one-step",action="store_true")
    parser.add_argument("--mcp",action="store_true")
    args=parser.parse_args()
    try: run(args.one_step,args.mcp)
    except ProbeFailure as e: raise SystemExit("ISSUER PROBE BLOCKED: "+str(e)) from None
    except Exception as e: raise SystemExit("ISSUER PROBE BLOCKED: "+type(e).__name__) from None
