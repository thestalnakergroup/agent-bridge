import asyncio, json, os, secrets, socket, subprocess, tempfile, time, unittest
import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
from postgres_fixture import TestDatabase

class Integration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.database=TestDatabase()
        cls.addClassCleanup(cls.database.close)
        cls.tokens={a:secrets.token_urlsafe(36) for a in ("agent_a","agent_b","unrelated")}
        with socket.socket() as s:
            s.bind(("127.0.0.1",0)); port=s.getsockname()[1]
        cls.base=f"http://127.0.0.1:{port}"
        env={k:v for k,v in os.environ.items() if k not in {"DATABASE_URL","DATABASE_URL_FILE","BRIDGE_TOKENS_FILE","BRIDGE_DB","BRIDGE_STORAGE_ADAPTER", "DATABASE_CA_FILE","DB_POOL_SIZE","BRIDGE_BIND_ADDR","BRIDGE_ALLOWED_HOSTS","BRIDGE_PUBLIC_URL","BRIDGE_ALLOW_INSECURE_LOCAL_HTTP","BRIDGE_AUTH_MODE"} and not k.startswith("BRIDGE_OAUTH_")}
        cls.stderr=open(os.path.join(cls.tmp.name,"stderr.log"),"wb")
        cls.addClassCleanup(cls.stderr.close)
        cls.process=subprocess.Popen(["target/debug/agent-bridge"],env={**env,"DATABASE_URL":cls.database.url,"BRIDGE_ALLOW_INSECURE_DB":"true","BRIDGE_TOKENS":json.dumps(cls.tokens),"PORT":str(port)},stdout=subprocess.DEVNULL,stderr=cls.stderr)
        cls.addClassCleanup(cls.stop)
        for _ in range(100):
            if cls.process.poll() is not None: raise RuntimeError("Server exited during startup")
            try:
                if httpx.post(cls.base+"/api/v1/whoami",json={},trust_env=False).status_code==401: break
            except httpx.TransportError: time.sleep(.1)
        else: raise RuntimeError("Server did not start")
    @classmethod
    def stop(cls):
        if cls.process.poll() is None:
            cls.process.terminate(); cls.process.wait(timeout=10)
    def rest(self,agent,tool,**args):
        return httpx.post(self.base+"/api/v1/"+tool,json=args,trust_env=False,headers={"Authorization":"Bearer "+self.tokens[agent]})
    def test_roundtrip(self):
        async def run():
            async with httpx.AsyncClient(trust_env=False,headers={"Authorization":"Bearer "+self.tokens["agent_a"]}) as client:
                async with streamable_http_client(self.base+"/mcp",http_client=client) as (read,write,_):
                    async with ClientSession(read,write) as session:
                        await session.initialize()
                        tools=await session.list_tools()
                        self.assertEqual(len(tools.tools),7)
                        who=await session.call_tool("whoami",{})
                        self.assertFalse(who.isError,who); self.assertEqual(who.structuredContent["agent"],"agent_a")
                        args={"recipient":"agent_b","title":"Demo shared task","details":"Compare two hypothetical dinner options.","request_id":"test-create-1"}
                        created=await session.call_tool("create_task",args)
                        self.assertFalse(created.isError,created)
                        task=created.structuredContent["task_id"]
                        dup=await session.call_tool("create_task",args)
                        self.assertEqual(dup.structuredContent["task_id"],task)
                        self.assertEqual(self.rest("agent_b","read_inbox").json()["messages"][0]["task_id"],task)
                        self.assertEqual(self.rest("unrelated","get_task",task_id=task).status_code,400)
                        self.assertFalse(self.rest("unrelated","read_inbox").json()["messages"])
                        self.assertEqual(self.rest("agent_a","update_task",task_id=task,status="accepted",note="Bad",request_id="bad1").status_code,400)
                        self.assertEqual(self.rest("agent_b","update_task",task_id=task,status="completed",note="Too early",request_id="bad2").status_code,400)
                        self.assertEqual(self.rest("agent_b","update_task",task_id=task,status="accepted",note="Accepted demo",request_id="accept1").json()["status"],"accepted")
                        self.assertEqual(self.rest("agent_b","send_message",recipient="agent_a",body="Question about demo",task_id=task,request_id="msg1").status_code,200)
                        self.assertEqual(self.rest("agent_b","send_message",recipient="unrelated",body="Leak",task_id=task,request_id="bad3").status_code,400)
                        self.assertEqual(self.rest("agent_b","update_task",task_id=task,status="completed",note="Demo completed.",request_id="finish1").json()["status"],"completed")
                        inbox=await session.call_tool("read_inbox",{"limit":2})
                        self.assertEqual(len(inbox.structuredContent["messages"]),2)
                        self.assertTrue(inbox.structuredContent["has_more"])
                        rest=await session.call_tool("read_inbox",{"after":inbox.structuredContent["next_cursor"]})
                        self.assertEqual(rest.structuredContent["messages"][0]["kind"],"task_completed")
                        self.assertFalse(rest.structuredContent["has_more"])
                        self.assertEqual(self.rest("agent_a","create_task",**{**args,"details":"Different"}).status_code,400)
        asyncio.run(run())
    def test_auth(self):
        self.assertEqual(httpx.post(self.base+"/api/v1/whoami",json={},trust_env=False).status_code,401)
        self.assertEqual(httpx.post(self.base+"/mcp",json={},trust_env=False).status_code,401)
        self.assertEqual(httpx.post(self.base+"/api/v1/whoami",json={},trust_env=False,headers={"Authorization":"Bearer invalid"}).status_code,401)
        self.assertEqual(self.rest("agent_b","send_message",recipient="unknown",body="Hello",request_id="no").status_code,400)
        self.assertEqual(self.rest("agent_b","send_message",sender="agent_a",recipient="unrelated",body="Spoof",request_id="spoof").status_code,400)
        self.assertEqual(httpx.post(self.base+"/api/v1/whoami",json={},trust_env=False,headers={"Authorization":"Bearer "+self.tokens["agent_b"],"Origin":"https://untrusted.invalid"}).status_code,403)

    def test_z_a2a_cross_transport(self):
        def rpc(agent,target,method,params,version="1.0"):
            r=httpx.post(self.base+"/agents/"+target+"/a2a",json={"jsonrpc":"2.0","id":1,"method":method,"params":params},trust_env=False,headers={"Authorization":"Bearer "+self.tokens[agent],"A2A-Version":version})
            self.assertEqual(r.status_code,200,r.text)
            return r.json()
        card=httpx.get(self.base+"/agents/agent_b/.well-known/agent-card.json",trust_env=False,headers={"Authorization":"Bearer "+self.tokens["agent_a"]}).json()
        self.assertEqual(card["supportedInterfaces"][0]["protocolVersion"],"1.0")
        self.assertFalse(card["capabilities"]["streaming"])
        msg={"messageId":"a2a-1","role":"ROLE_USER","parts":[{"text":"Compare hypothetical plans."}]}
        params={"message":msg,"configuration":{"returnImmediately":True}}
        self.assertEqual(rpc("agent_a","agent_b","SendMessage",params,"0.3")["error"]["code"],-32009)
        self.assertEqual(rpc("agent_a","agent_b","SendMessage",{"message":msg})["error"]["code"],-32004)
        created=rpc("agent_a","agent_b","SendMessage",params)["result"]["task"]
        tid,ctx=created["id"],created["contextId"]
        self.assertEqual(created["status"]["state"],"TASK_STATE_SUBMITTED")
        self.assertEqual(created["history"][0]["messageId"],"a2a-1")
        self.assertEqual(rpc("agent_a","agent_b","SendMessage",params)["result"]["task"]["id"],tid)
        self.assertEqual(rpc("unrelated","agent_b","GetTask",{"id":tid})["error"]["code"],-32001)
        self.assertEqual(rpc("agent_a","unrelated","GetTask",{"id":tid})["error"]["code"],-32001)
        self.assertEqual(self.rest("agent_b","get_task",task_id=tid).json()["task"]["details"],"Compare hypothetical plans.")
        self.assertEqual(self.rest("agent_b","update_task",task_id=tid,status="accepted",note="Accepted",request_id="a2a-accept").status_code,200)
        follow={"messageId":"a2a-2","taskId":tid,"contextId":ctx,"role":"ROLE_USER","parts":[{"text":"Use option B."}]}
        self.assertEqual(rpc("agent_a","agent_b","SendMessage",{"message":{**follow,"contextId":"wrong"},"configuration":{"returnImmediately":True}})["error"]["code"],-32602)
        self.assertEqual(rpc("agent_a","agent_b","SendMessage",{"message":follow,"configuration":{"returnImmediately":True,"historyLength":1}})["result"]["task"]["history"][0]["messageId"],"a2a-2")
        self.assertEqual(self.rest("agent_b","update_task",task_id=tid,status="completed",note="Option B preferred.",request_id="a2a-finish").status_code,200)
        final=rpc("agent_a","agent_b","GetTask",{"id":tid,"historyLength":0})["result"]
        self.assertEqual(final["status"]["state"],"TASK_STATE_COMPLETED")
        self.assertEqual(final["artifacts"][0]["parts"][0]["text"],"Option B preferred.")
        self.assertNotIn("history",final)
        listed=rpc("agent_a","agent_b","ListTasks",{"contextId":ctx,"pageSize":1})["result"]
        self.assertEqual(listed["totalSize"],1)
        self.assertEqual(listed["tasks"][0]["id"],tid)
        second=rpc("agent_a","agent_b","SendMessage",{"message":{**msg,"messageId":"a2a-3","contextId":ctx},"configuration":{"returnImmediately":True}})["result"]["task"]
        self.assertEqual(second["contextId"],ctx)
        self.assertNotEqual(second["id"],tid)
        cancelled=rpc("agent_a","agent_b","CancelTask",{"id":second["id"]})["result"]
        self.assertEqual(cancelled["status"]["state"],"TASK_STATE_CANCELED")
        self.assertEqual(rpc("agent_a","agent_b","CancelTask",{"id":tid})["error"]["code"],-32002)
        self.assertEqual(rpc("agent_a","agent_b","SendMessage",{"message":{**follow,"messageId":"a2a-4"},"configuration":{"returnImmediately":True}})["error"]["code"],-32004)


if __name__=="__main__": unittest.main(verbosity=2)
