"""Managed lab black-box tests with synthetic keys and a disposable local DB.

Never use a production issuer, credentials, managed database, or listener.
"""
import json
import hashlib
import os
import re
from pathlib import Path
import secrets
import subprocess
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlsplit, urlunsplit
from uuid import uuid4

import httpx
import psycopg
from psycopg import sql
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from test_oauth import b64url, encoded_json, jwk_for, KID
from test_security import allocate_port

BIN = Path("target/debug/agent-bridge-managed-lab").resolve()
ISS = "https://issuer.example.invalid"
RESOURCE = "https://bridge.example.invalid/mcp"
CLIENT = "synthetic-host"
OTHER_CLIENT = "synthetic-other-host"


class ManagedLab(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not BIN.is_file():
            if os.environ.get("CI"):
                raise RuntimeError("CI must build the managed-lab feature")
            raise unittest.SkipTest("build with cargo build --features managed-lab")
        cls.signer = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.forged = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def setUp(self):
        admin = os.environ.get("BRIDGE_TEST_DATABASE_URL", "")
        parsed = urlsplit(admin)
        if (parsed.scheme != "postgresql" or parsed.hostname != "127.0.0.1"
                or parsed.username != "bridge_test" or parsed.path != "/postgres"
                or parsed.query != "sslmode=disable" or parsed.fragment or not parsed.port):
            raise RuntimeError("managed lab requires disposable loopback PostgreSQL")
        self.dbname = "managed_lab_" + secrets.token_hex(12)
        self.dburl = urlunsplit((parsed.scheme, parsed.netloc, "/" + self.dbname, parsed.query, ""))
        with psycopg.connect(admin, hostaddr="127.0.0.1", autocommit=True) as db:
            db.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(self.dbname)))

        def drop_db():
            with psycopg.connect(admin, hostaddr="127.0.0.1", autocommit=True) as db:
                db.execute(sql.SQL("DROP DATABASE {} WITH (FORCE)").format(sql.Identifier(self.dbname)))
        self.addCleanup(drop_db)

        self.workspace = str(uuid4())
        self.other_workspace = str(uuid4())
        self.owner = str(uuid4())
        self.peer = str(uuid4())
        self.host = str(uuid4())
        self.a, self.b, self.c, self.a2, self.b2 = [str(uuid4()) for _ in range(5)]
        self.bindings = {c:(str(uuid4()),str(uuid4())) for c in (self.a,self.b,self.c,self.a2,self.b2)}
        with psycopg.connect(self.dburl, hostaddr="127.0.0.1", autocommit=True) as db:
            db.execute(Path("src/workspaces.sql").read_text())
            db.execute("INSERT INTO managed_bridge.workspaces(id) VALUES (%s),(%s)",
                       (self.workspace,self.other_workspace))
            db.execute("INSERT INTO managed_bridge.accounts(id,issuer,subject) VALUES(%s,%s,'owner'),(%s,%s,'peer')",
                       (self.owner,ISS,self.peer,ISS))
            member, peer_member, other_member = [str(uuid4()) for _ in range(3)]
            db.execute("INSERT INTO managed_bridge.members(workspace_id,id,account_id,alias,role) VALUES"
                       "(%s,%s,%s,'owner','owner'),(%s,%s,%s,'peer','member'),(%s,%s,%s,'owner','owner')",
                       (self.workspace,member,self.owner,self.workspace,peer_member,self.peer,self.other_workspace,other_member,self.owner))
            db.execute("INSERT INTO managed_bridge.host_clients(id,issuer,client_id,resource) VALUES(%s,%s,%s,%s)",
                       (self.host,ISS,CLIENT,RESOURCE))
            callback="https://host.example.invalid/callback"
            db.execute("INSERT INTO managed_bridge.host_callbacks(host_id,redirect_uri) VALUES(%s,%s)",(self.host,callback))

            for conn, ws, m, alias in (
                (self.a,self.workspace,member,"agent-a"),(self.b,self.workspace,peer_member,"agent-b"),
                (self.c,self.workspace,member,"agent-c"),(self.a2,self.other_workspace,other_member,"agent-a"),
                (self.b2,self.other_workspace,other_member,"agent-b"),
            ):
                db.execute("INSERT INTO managed_bridge.connections(id,workspace_id,member_id,host_id,alias) VALUES(%s,%s,%s,%s,%s)",
                           (conn,ws,m,self.host,alias))
                # Explicit synthetic adapter fixture. The Rust consent tests
                # separately exercise the immutable grant creation transaction.
                grant,sid=self.bindings[conn]
                choice=str(uuid4())
                account=self.peer if conn==self.b else self.owner
                session_hash=hashlib.sha256(sid.encode()).digest()
                db.execute("INSERT INTO managed_bridge.authorization_choices(id,account_id,host_id,issuer,client_id,resource,redirect_uri,"
                           "authorization_hash,session_hash,pkce_hash,consent_hash,expires_at,consumed_at) VALUES"
                           "(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,clock_timestamp()+interval '5 minutes',clock_timestamp())",
                           (choice,account,self.host,ISS,CLIENT,RESOURCE,callback,secrets.token_bytes(32),session_hash,secrets.token_bytes(32),secrets.token_bytes(32)))
                db.execute("INSERT INTO managed_bridge.authorization_choice_options(choice_id,connection_id) VALUES(%s,%s)",(choice,conn))
                db.execute("INSERT INTO managed_bridge.issuer_grants(id,workspace_id,connection_id,host_id,issuer,client_id,resource,session_hash,choice_id)"
                           " VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s)",(grant,ws,conn,self.host,ISS,CLIENT,RESOURCE,session_hash,choice))


        self.temp = tempfile.TemporaryDirectory(prefix="managed-lab-test-")
        self.addCleanup(self.temp.cleanup)
        jwks = Path(self.temp.name)/"jwks.json"
        jwks.write_text(json.dumps({"keys":[jwk_for(self.signer)]}))
        jwks.chmod(0o600)
        # Trusted independent synthetic provider sessions. The browser never
        # supplies issuer, subject, OAuth host, PKCE context or session IDs.
        self.ui_codes={label:secrets.token_hex(32) for label in ("owner","guest","intruder")}
        fixtures=[]
        for label,proof in self.ui_codes.items():
            fixtures.append({"code_hash":hashlib.sha256(proof.encode()).hexdigest(),
                "subject":"lab-"+label,"display_name":"Lab "+label,
                "client_id":CLIENT,"redirect_uri":"https://host.example.invalid/callback",
                "authorization_session_id":str(uuid4()),"provider_session_id":str(uuid4()),
                "pkce_s256_challenge":b64url(secrets.token_bytes(32))})
        ui_file=Path(self.temp.name)/"ui-fixtures.json"
        ui_file.write_text(json.dumps(fixtures))
        ui_file.chmod(0o600)

        self.port = allocate_port()
        self.base = f"http://127.0.0.1:{self.port}"
        self.env = {k:v for k,v in os.environ.items() if k in ("PATH","LD_LIBRARY_PATH","TZ","LANG","LC_ALL")}
        self.env.update({
            "BRIDGE_MANAGED_LAB_ENABLE":"true",
            "BRIDGE_MANAGED_LAB_UI_ENABLE":"true",
            "BRIDGE_MANAGED_LAB_UI_FIXTURES":str(ui_file),
            "BRIDGE_MANAGED_LAB_ISSUER":ISS,
            "BRIDGE_MANAGED_LAB_RESOURCE":RESOURCE,
            "BRIDGE_MANAGED_LAB_CLIENTS":CLIENT+","+OTHER_CLIENT,
            "BRIDGE_MANAGED_LAB_JWKS":str(jwks),
            "BRIDGE_MANAGED_LAB_DB_URL":self.dburl,
            "BRIDGE_MANAGED_LAB_PORT":str(self.port),
        })
        self.logs = Path(self.temp.name)/"stderr.log"
        with self.logs.open("wb") as logs:
            self.server=subprocess.Popen([str(BIN)],env=self.env,stdout=subprocess.DEVNULL,stderr=logs)
        def stop():
            if self.server.poll() is None:
                self.server.terminate()
                self.server.wait(timeout=10)
        self.addCleanup(stop)
        self.http = httpx.Client(trust_env=False,timeout=10)
        self.addCleanup(self.http.close)
        for _ in range(80):
            if self.server.poll() is not None:
                self.fail("managed lab failed startup")
            try:
                if self.http.get(self.base+"/healthz").json().get("mode")=="managed-lab":
                    break
            except httpx.TransportError:
                pass
            time.sleep(.1)
        else:
            self.fail("managed lab not ready")

    def token(self, conn=None, subject="owner", *, claims=None, omit=(), header=None, signer=None):
        now=int(time.time())
        selected=conn or self.a
        grant,sid=self.bindings.get(selected,(str(uuid4()),str(uuid4())))
        payload={"iss":ISS,"sub":subject,"aud":RESOURCE,"iat":now-1,"nbf":now-1,
                 "exp":now+120,"scope":"bridge:access","client_id":CLIENT,
                 "azp":CLIENT,"bridge_connection_id":selected,"bridge_grant_id":grant,"sid":sid,"jti":str(uuid4()),**(claims or {})}
        for key in omit:
            payload.pop(key,None)
        protected={"alg":"RS256","typ":"at+jwt","kid":KID,**(header or {})}
        data=f"{encoded_json(protected)}.{encoded_json(payload)}".encode()
        signature=(signer or self.signer).sign(data,padding.PKCS1v15(),hashes.SHA256())
        return data.decode()+"."+b64url(signature)

    def post(self, action, token=None, args=None, headers=None):
        h=dict(headers or {})
        if token is not None:
            h["Authorization"]="Bearer "+token
        return self.http.post(self.base+"/api/v1/"+action,headers=h,json={} if args is None else args)

    def test_strict_signed_access_and_selector(self):
        good=self.token()
        self.assertEqual(self.post("whoami",good).json()["connection_id"],self.a)
        self.assertEqual(self.post("whoami",self.token(self.a2)).json()["connection_id"],self.a2)
        self.assertEqual(self.post("whoami",self.token(claims={"aud":[RESOURCE]})).status_code,200)
        self.assertEqual(self.post("whoami").status_code,401)
        duplicate=self.http.post(self.base+"/api/v1/whoami",json={},headers=[
            ("Authorization","Bearer "+good),("Authorization","Bearer "+self.token(self.a2))])
        self.assertEqual(duplicate.status_code,401)

        now=int(time.time())
        invalid=[
            self.token(signer=self.forged),
            self.token(header={"typ":"JWT"}),
            self.token(header={"alg":"HS256"}),
            self.token(header={"jku":"https://invalid.example/key"}),
            self.token(claims={"iss":"https://wrong.example.invalid"}),
            self.token(claims={"aud":"https://other.example.invalid/mcp"}),
            self.token(claims={"aud":[RESOURCE,"https://other.example.invalid/mcp"]}),
            self.token(claims={"scope":"unrelated"}),
            self.token(claims={"client_id":"unregistered","azp":"unregistered"}),
            self.token(claims={"azp":OTHER_CLIENT}),
            self.token(claims={"exp":now-1}),
            self.token(claims={"exp":now+1000}),
            self.token(claims={"iat":now+60}),
            self.token(claims={"nbf":now+60}),
            self.token(claims={"token_use":"id"}),
            self.token(omit=("bridge_connection_id",)),
            self.token(omit=("bridge_grant_id",)),
            self.token(omit=("sid",)),
            self.token(omit=("client_id",)),
            self.token(omit=("iat",)),
            self.token(omit=("scope",)),
            self.token(claims={"bridge_connection_id":"agent-a"}),
            self.token(claims={"bridge_connection_id":[self.a,self.a2]}),
        ]
        for token in invalid:
            response=self.post("whoami",token)
            self.assertEqual(response.status_code,401)
            self.assertEqual(response.json(),{"error":"lab request unavailable"})
            self.assertNotIn(token,response.text)
        self.assertEqual(self.post("whoami",self.token(self.b)).status_code,403)
        self.assertEqual(self.post("whoami",self.token(claims={"bridge_connection_id":self.a2})).status_code,403)
        self.assertEqual(self.post("whoami",self.token(claims={"bridge_grant_id":self.bindings[self.a2][0]})).status_code,403)
        self.assertEqual(self.post("whoami",self.token(claims={"sid":self.bindings[self.a2][1]})).status_code,403)

        self.assertEqual(self.post("whoami",self.token(str(uuid4()))).status_code,403)
        self.assertEqual(self.post("whoami",self.token(claims={"client_id":OTHER_CLIENT,"azp":OTHER_CLIENT})).status_code,403)
        for args in ({"workspace":self.other_workspace},{"connection_id":self.a2},{"bridge_connection_id":self.a2}):
            self.assertEqual(self.post("whoami",good,args).status_code,400)
        self.assertEqual(self.post("whoami",good,headers={"Origin":"https://external.example.invalid"}).status_code,403)
        self.assertEqual(self.post("whoami",good,headers={"Host":"external.example.invalid"}).status_code,403)
        self.assertEqual(self.post("whoami",good,headers={"X-Forwarded-For":"127.0.0.1"}).status_code,403)
        self.assertNotIn(good,self.logs.read_text())

    def test_scoped_http_operations_and_revocation(self):
        a,b,c,a2,b2=self.token(),self.token(self.b,"peer"),self.token(self.c),self.token(self.a2),self.token(self.b2)
        peers=self.post("list_peers",a).json()["peers"]
        self.assertEqual({p["connection_id"] for p in peers},{self.b,self.c})
        self.assertEqual({p["connection_id"] for p in self.post("list_peers",a2).json()["peers"]},{self.b2})
        command={"recipient":self.b,"body":"synthetic","request_id":"same-key"}
        first=self.post("send_message",a,command).json()
        self.assertEqual(self.post("send_message",a,command).json(),first)
        self.assertEqual(self.post("send_message",a,{**command,"body":"changed"}).status_code,403)
        self.assertEqual(self.post("send_message",a,{**command,"recipient":self.b2}).status_code,403)
        foreign=self.post("send_message",a2,{**command,"recipient":self.b2}).json()
        self.assertNotEqual(first["message_id"],foreign["message_id"])
        inbox=self.post("read_inbox",b).json()
        self.assertEqual(inbox["messages"][0]["id"],first["message_id"])
        self.assertEqual(self.post("read_inbox",b2,{"after":inbox["cursor"]}).status_code,403)
        self.assertEqual(self.post("read_inbox",c).json()["messages"],[])
        t=self.post("create_task",a,{"recipient":self.b,"title":"synthetic task","details":"synthetic test","request_id":"task"}).json()
        tid=t["task_id"]
        self.assertEqual(self.post("get_task",a2,{"task_id":tid}).status_code,403)
        self.assertEqual(self.post("get_task",c,{"task_id":tid}).status_code,403)
        self.assertEqual(self.post("update_task",a,{"task_id":tid,"status":"accepted","note":"bad","request_id":"bad"}).status_code,403)
        accepted=self.post("update_task",b,{"task_id":tid,"status":"accepted","note":"ok","request_id":"accept"})
        self.assertEqual(accepted.status_code,200)
        self.assertEqual(self.post("update_task",b,{"task_id":tid,"status":"completed","note":"ok","request_id":"complete"}).status_code,200)
        self.assertEqual(self.post("get_task",a,{"task_id":tid}).json()["task"]["status"],"completed")
        # Synthetic direct management fixture; workspace lock models revocation
        # primitive rather than exposing an unimplemented administration API.
        with psycopg.connect(self.dburl) as db:
            db.execute("SELECT id FROM managed_bridge.workspaces WHERE id=%s FOR UPDATE",(self.workspace,))
            db.execute("UPDATE managed_bridge.connections SET revoked_at=clock_timestamp() WHERE id=%s",(self.b,))
        self.assertEqual(self.post("whoami",b).status_code,403)
        self.assertEqual(self.post("read_inbox",b).status_code,403)
        self.assertEqual(self.post("send_message",a,command).status_code,403)
        self.assertEqual(self.post("whoami",a2).status_code,200)

    def test_immutable_issuer_grant_refresh_and_revocation(self):
        # The synthetic signer models successive access tokens issued by a
        # provider after refresh, not an actual OAuth refresh endpoint.
        first=self.token(self.a)
        refresh=self.token(self.a)
        self.assertNotEqual(first,refresh)
        self.assertEqual(self.post("whoami",first).json()["connection_id"],self.a)
        self.assertEqual(self.post("whoami",refresh).json()["connection_id"],self.a)
        self.assertEqual(self.post("whoami",self.token(self.a2)).json()["connection_id"],self.a2)
        with psycopg.connect(self.dburl) as db:
            db.execute("SELECT id FROM managed_bridge.workspaces WHERE id=%s FOR UPDATE",(self.workspace,))
            db.execute("UPDATE managed_bridge.issuer_grants SET revoked_at=clock_timestamp() WHERE id=%s",(self.bindings[self.a][0],))
        self.assertEqual(self.post("whoami",first).status_code,403)
        self.assertEqual(self.post("whoami",self.token(self.a)).status_code,403)
        self.assertEqual(self.post("whoami",self.token(self.a2)).status_code,200)

    def test_expiry_during_workspace_lock_wait(self):
        with psycopg.connect(self.dburl) as db, ThreadPoolExecutor(max_workers=1) as pool:
            db.execute("SELECT id FROM managed_bridge.workspaces WHERE id=%s FOR UPDATE",(self.workspace,))
            expires=int(time.time())+3
            token=self.token(claims={"exp":expires})
            future=pool.submit(self.post,"whoami",token)
            # Confirm the request has verified the JWT and reached its actual
            # connection resolver, rather than simply submitting an expired JWT.
            deadline=time.monotonic()+2.5
            while time.monotonic()<deadline:
                with psycopg.connect(self.dburl,autocommit=True) as observer:
                    waiting=observer.execute("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock')").fetchone()[0]
                if waiting:
                    break
                time.sleep(.02)
            else:
                db.rollback()
                self.fail("request did not reach workspace lock")
            while time.time()<expires+.1:
                time.sleep(.03)
            db.commit()
            self.assertEqual(future.result(timeout=5).status_code,403)
        self.assertEqual(self.post("whoami",token).status_code,401)

    def test_synthetic_browser_account_first_onboarding(self):
        owner=httpx.Client(trust_env=False,timeout=10,follow_redirects=True)
        guest=httpx.Client(trust_env=False,timeout=10,follow_redirects=True)
        intruder=httpx.Client(trust_env=False,timeout=10,follow_redirects=True)
        for browser in (owner,guest,intruder):
            self.addCleanup(browser.close)
        url=self.base+"/onboarding"
        origin={"Origin":self.base}
        def page(browser):
            response=browser.get(url)
            self.assertEqual(response.status_code,200)
            self.assertEqual(response.headers["Cache-Control"],"no-store")
            self.assertIn("Synthetic onboarding lab",response.text)
            return response.text
        def login(browser,label):
            r=browser.post(url+"/sign-in",headers=origin,data={"code":self.ui_codes[label]})
            self.assertEqual(r.status_code,200)
            self.assertIn("Signed in as <strong>Lab "+label,r.text)
        def csrf(text):
            return re.search(r'name="csrf" value="([0-9a-f]{64})"',text).group(1)
        def post(browser,action,**fields):
            r=browser.post(url+"/"+action,headers=origin,data={"csrf":csrf(page(browser)),**fields})
            self.assertEqual(r.status_code,200)
            return r.text
        self.assertIn("One-time synthetic sign-in proof",page(owner))
        self.assertEqual(owner.post(url+"/sign-in",headers={"Origin":"https://external.example.invalid"},data={"code":self.ui_codes["owner"]}).status_code,403)
        login(owner,"owner")
        login(guest,"guest")
        login(intruder,"intruder")
        self.assertEqual(intruder.post(url+"/sign-in",headers=origin,data={"code":self.ui_codes["owner"]}).status_code,401)
        self.assertIn("No workspace yet",page(guest))
        self.assertIn("Join a workspace before connecting",post(guest,"begin-consent"))
        self.assertIn("Workspace created",post(owner,"create-workspace",alias="lab-family"))
        owner_page=page(owner)
        workspace=re.search(r"<option value='([0-9a-f-]{36})'>lab-family",owner_page).group(1)
        # A forged CSRF, foreign origin, or raw subject parameter cannot create
        # a workspace or substitute the independently authenticated identity.
        self.assertEqual(guest.post(url+"/create-workspace",headers=origin,data={"csrf":csrf(owner_page),"alias":"bad"}).status_code,403)
        self.assertIn("action was unavailable",post(guest,"create-workspace",alias="bad",subject="lab-owner"))
        response=post(guest,"enrollment")
        reference=re.search(r"Enrollment reference: ([0-9a-f]{64})",response).group(1)
        self.assertIn("Review recipient: <strong>Lab guest",post(owner,"lookup-enrollment",reference=reference))
        # An owner must explicitly review/confirm; only a bound recipient can redeem.
        response=post(owner,"issue-invite",workspace=workspace,alias="collaborator")
        invitation=re.search(r"Invitation code: ([0-9a-f]{64})",response).group(1)
        self.assertIn("action was unavailable",post(intruder,"accept-invite",invite=invitation))
        self.assertIn("Invitation accepted",post(guest,"accept-invite",invite=invitation))
        self.assertIn("Create your own connection",post(guest,"begin-consent"))
        self.assertIn("Assistant connection created",post(guest,"create-connection",workspace=workspace,alias="guest-assistant"))
        consent=post(guest,"begin-consent")
        self.assertIn("Nothing is selected by default",consent)
        self.assertIn("Approve selected connection",consent)
        connection=re.search(r"<option value='([0-9a-f-]{36})'>guest-assistant",consent).group(1)
        self.assertIn("action was unavailable",post(guest,"approve",connection=self.a2))
        approved=post(guest,"approve",connection=connection)
        self.assertIn("<strong>Approved:</strong> guest-assistant",approved)
        self.assertIn("No OAuth token was issued",approved)
        with psycopg.connect(self.dburl) as db:
            count=db.execute("SELECT count(*) FROM managed_bridge.issuer_grants WHERE connection_id=%s AND revoked_at IS NULL",(connection,)).fetchone()[0]
            self.assertEqual(count,1)
        self.assertIn("Disconnected. To reconnect",post(guest,"disconnect"))
        with psycopg.connect(self.dburl) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM managed_bridge.issuer_grants WHERE connection_id=%s AND revoked_at IS NOT NULL",(connection,)).fetchone()[0],1)
        self.assertNotIn("Approve selected connection",page(guest))
        self.assertNotIn(invitation,self.logs.read_text())
        self.assertNotIn(self.ui_codes["guest"],self.logs.read_text())
        self.assertNotIn("name=\"client_secret\"",approved)

    def test_lab_configuration_refuses_production_like_settings(self):
        for changes in (
            {"BRIDGE_MANAGED_LAB_ENABLE":"false"},
            {"BRIDGE_MANAGED_LAB_ISSUER":"https://example.com"},
            {"BRIDGE_MANAGED_LAB_RESOURCE":"https://example.com/mcp"},
            {"BRIDGE_MANAGED_LAB_DB_URL":self.dburl.replace("127.0.0.1","example.com")},
            {"BRIDGE_MANAGED_LAB_DB_URL":self.dburl.replace(self.dbname,"postgres")},
        ):
            p=subprocess.run([str(BIN)],env={**self.env,**changes},capture_output=True,timeout=5)
            self.assertNotEqual(p.returncode,0)
            self.assertIn(b"managed lab configuration rejected",p.stderr)
            self.assertNotIn(self.dburl.encode(),p.stderr)
