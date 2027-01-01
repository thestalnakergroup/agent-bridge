"""Real managed-lab MCP HTTP client for the synthetic issuer probe only."""
from contextlib import contextmanager
import json
import os
import subprocess
import time
from uuid import uuid4

import httpx
from probe_keycloak_sessions import CLIENT, RESOURCE, ROOT, check, free_port

class ManagedMcp:
    def __init__(self,url):
        self.url=url
        self.client=httpx.Client(trust_env=False,timeout=10)
        self.version="2025-06-18"

    def rpc(self,token,method,params=None,*,denied=False,tool_error=False,notification=False):
        headers={"Accept":"application/json, text/event-stream","MCP-Protocol-Version":self.version}
        if token:
            headers["Authorization"]="Bearer "+token
        body={"jsonrpc":"2.0","method":method}
        if not notification:
            body["id"]=str(uuid4())
        if params is not None:
            body["params"]=params
        response=self.client.post(self.url+"/mcp",headers=headers,json=body)
        if denied:
            check(response.status_code==401,"unauthorized MCP request accepted")
            return None
        if notification:
            check(response.status_code==202,"MCP notification not accepted")
            return None
        check(response.status_code==200,"MCP HTTP request failed")
        msg=response.json()
        check(msg.get("id")==body["id"],"MCP response id mismatch")
        if tool_error:
            check("error" in msg or msg.get("result",{}).get("isError") is True,
                  "forbidden MCP tool succeeded")
            return None
        check("error" not in msg and not msg.get("result",{}).get("isError"),"MCP tool failed")
        return msg["result"]

    def initialize(self,token,*,denied=False):
        result=self.rpc(token,"initialize",{"protocolVersion":self.version,"capabilities":{},
            "clientInfo":{"name":"synthetic-managed-probe","version":"0.1"}},denied=denied)
        if denied:
            return
        check(result["protocolVersion"]==self.version and "tools" in result["capabilities"]
            and "events" not in result["capabilities"],"MCP capabilities mismatch")
        self.rpc(token,"notifications/initialized",notification=True)
        tools=self.rpc(token,"tools/list")["tools"]
        check({t["name"] for t in tools}=={"whoami","list_peers","read_inbox","send_message",
              "create_task","update_task","get_task","list_tasks"},"MCP tools mismatch")
        check(all(t["inputSchema"]["type"]=="object" for t in tools),"MCP tool schema missing")

    def call(self,token,name,args=None,*,denied=False,tool_error=False):
        result=self.rpc(token,"tools/call",{"name":name,"arguments":args or {}},
                        denied=denied,tool_error=tool_error)
        if denied or tool_error:
            return None
        check(isinstance(result.get("structuredContent"),dict),"MCP structured result missing")
        return result["structuredContent"]

@contextmanager
def managed_mcp(lab,path,issuer,keys):
    jwks=path/"managed-mcp-jwks.json"
    jwks.write_text(json.dumps(keys));jwks.chmod(0o600)
    port=free_port()
    url=f"http://127.0.0.1:{port}"
    db=os.environ["BRIDGE_TEST_DATABASE_URL"].replace("/postgres?","/"+lab.env["BRIDGE_ISSUER_PROBE_DB"]+"?")
    check("/issuer_probe_" in db,"disposable MCP database required")
    env={**os.environ,"BRIDGE_MANAGED_LAB_ENABLE":"true","BRIDGE_MANAGED_LAB_MCP_ENABLE":"true",
         "BRIDGE_MANAGED_LAB_PROVIDER_PROBE":"true","BRIDGE_MANAGED_LAB_UI_ENABLE":"false",
         "BRIDGE_MANAGED_LAB_ISSUER":issuer,"BRIDGE_MANAGED_LAB_RESOURCE":RESOURCE,
         "BRIDGE_MANAGED_LAB_CLIENTS":CLIENT,"BRIDGE_MANAGED_LAB_JWKS":str(jwks),
         "BRIDGE_MANAGED_LAB_DB_URL":db,"BRIDGE_MANAGED_LAB_PORT":str(port)}
    process=subprocess.Popen([str(ROOT/"target/debug/agent-bridge-managed-lab")],env=env,
                             stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    mcp=ManagedMcp(url)
    try:
        ready=False
        for _ in range(60):
            if process.poll() is not None:
                break
            try:
                if mcp.client.get(url+"/healthz").status_code==200:
                    ready=True;break
            except httpx.TransportError:
                pass
            time.sleep(.25)
        check(ready,"managed MCP lab did not start")
        yield mcp
    finally:
        mcp.client.close()
        if process.poll() is None:
            process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill();process.wait()

def exchange_tasks(mcp,first,peer,foreign,first_id,peer_id,foreign_id):
    mcp.initialize(first);mcp.initialize(peer);mcp.initialize(foreign)
    check(mcp.call(first,"whoami")["connection_id"]==first_id,"first MCP identity wrong")
    check(mcp.call(peer,"whoami")["connection_id"]==peer_id,"peer MCP identity wrong")
    check(mcp.call(foreign,"whoami")["connection_id"]==foreign_id,"foreign MCP identity wrong")
    visible={x["connection_id"] for x in mcp.call(first,"list_peers")["peers"]}
    check(peer_id in visible and foreign_id not in visible,"MCP peer isolation failed")
    before=mcp.call(peer,"read_inbox")["cursor"]
    request={"recipient":peer_id,"body":"Synthetic shared message","request_id":str(uuid4())}
    receipt=mcp.call(first,"send_message",request)
    check(mcp.call(first,"send_message",request)==receipt,"MCP retry not idempotent")
    inbox=mcp.call(peer,"read_inbox",{"after":before})
    check(sum(msg["id"]==receipt["message_id"] for msg in inbox["messages"])==1,"MCP delivery missing/duplicated")
    mcp.call(foreign,"read_inbox",{"after":inbox["cursor"]},tool_error=True)
    mcp.call(first,"send_message",{**request,"recipient":foreign_id,"request_id":str(uuid4())},tool_error=True)
    task=mcp.call(first,"create_task",{"recipient":peer_id,"title":"Synthetic task","details":"Shared test",
                                     "request_id":str(uuid4())})
    task_id=task["task_id"]
    check(mcp.call(peer,"get_task",{"task_id":task_id})["task"]["status"]=="pending","task not pending")
    mcp.call(foreign,"get_task",{"task_id":task_id},tool_error=True)
    mcp.call(foreign,"update_task",{"task_id":task_id,"status":"accepted","note":"foreign",
                                   "request_id":str(uuid4())},tool_error=True)
    for status in ("accepted","completed"):
        mcp.call(peer,"update_task",{"task_id":task_id,"status":status,"note":"Synthetic status",
                                      "request_id":str(uuid4())})
    check(mcp.call(first,"get_task",{"task_id":task_id})["task"]["status"]=="completed","task not completed")
    check(task_id not in {t["id"] for t in mcp.call(foreign,"list_tasks")["tasks"]},"foreign task leaked")
    print("Actual managed MCP initialize/list tools, scoped peer/inbox/message/task lifecycle, retry and tenant denial passed",flush=True)
