import asyncio, json, os, secrets, socket, subprocess, tempfile, time, unittest
import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

class Integration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory()
        cls.tokens={a:secrets.token_urlsafe(36) for a in ("agent_a","agent_b","unrelated")}
        with socket.socket() as s:
            s.bind(("127.0.0.1",0)); port=s.getsockname()[1]
        cls.base=f"http://127.0.0.1:{port}"
        cls.process=subprocess.Popen(["target/debug/agent-bridge"],env={**os.environ,"BRIDGE_DB":cls.tmp.name+"/test.db","BRIDGE_TOKENS":json.dumps(cls.tokens),"PORT":str(port)},stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
        for _ in range(100):
            try:
                if httpx.post(cls.base+"/api/v1/whoami",json={},trust_env=False).status_code==401: break
            except httpx.TransportError: time.sleep(.1)
        else: raise RuntimeError("Server did not start")
    @classmethod
    def tearDownClass(cls):
        cls.process.terminate(); cls.process.wait(timeout=10)
        cls.process.stderr.close(); cls.tmp.cleanup()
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

if __name__=="__main__": unittest.main(verbosity=2)
