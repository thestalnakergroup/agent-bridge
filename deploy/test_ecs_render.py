import importlib.util
import json
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location("ecs_render", Path(__file__).with_name("ecs-render.py"))
renderer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(renderer)

FIXTURE = {
    "AWS_REGION": "us-east-1",
    "EXECUTION_ROLE_ARN": "arn:aws:iam::123456789012:role/agent-bridge-execution",
    "RUNTIME_SECRET_ARN": "arn:aws:secretsmanager:us-east-1:123456789012:secret:bridge/runtime-abcdef",
    "APP_IMAGE": "123456789012.dkr.ecr.us-east-1.amazonaws.com/agent-bridge@sha256:" + "a"*64,
    "DB_HOST": "synthetic.c123.us-east-1.rds.amazonaws.com",
    "PUBLIC_HOST": "bridge.example.com",
    "OAUTH_ISSUER": "https://auth.example.com/realms/test",
}

class TestRender(unittest.TestCase):
    def test_render_secure_defaults(self):
        out = renderer.render(FIXTURE)
        self.assertEqual(out, renderer.render(FIXTURE))
        self.assertNotIn("taskRoleArn", out)
        self.assertEqual((out["cpu"],out["memory"]),("256","1024"))
        self.assertNotIn("${",json.dumps(out))
        init, app, health = out["containerDefinitions"]
        self.assertEqual(init["user"],"0")
        self.assertTrue(app["mountPoints"][0]["readOnly"])
        self.assertEqual(app["dependsOn"], [{"containerName":"credential-init","condition":"SUCCESS"}])
        self.assertNotIn("secrets",app)
        self.assertNotIn("mountPoints",health)
        self.assertEqual(len(init["secrets"]),4)
        self.assertEqual(app["user"],"10001:10001")
        self.assertIn("sslmode=verify-full",init["command"][0])
        self.assertIn("header_up Host 127.0.0.1:8765",health["command"][0])
        self.assertEqual({x["name"]:x["value"] for x in app["environment"]}["BRIDGE_ALLOW_INSECURE_DB"],"false")
        self.assertTrue(all(c["logConfiguration"]["options"]["mode"]=="non-blocking" for c in (init,app,health)))

    def test_optional_wake_features(self):
        task_role = "arn:aws:iam::123456789012:role/agent-bridge-task"
        default = renderer.render(FIXTURE)
        self.assertEqual({item["name"]:item["value"] for item in default["containerDefinitions"][1]["environment"]}["BRIDGE_EVENTS_ENABLED"], "false")
        self.assertEqual({item["name"]:item["value"] for item in default["containerDefinitions"][1]["environment"]}["BRIDGE_EMAIL_WAKE_ENABLED"], "false")
        events_only = renderer.render(dict(FIXTURE, BRIDGE_EVENTS_ENABLED="true"))
        self.assertNotIn("taskRoleArn", events_only)
        self.assertNotIn("secrets", events_only["containerDefinitions"][1])
        staged = renderer.render(dict(FIXTURE, TASK_ROLE_ARN=task_role))
        self.assertEqual(staged["taskRoleArn"], task_role)
        self.assertNotIn("secrets", staged["containerDefinitions"][1])
        enabled = renderer.render(dict(FIXTURE, TASK_ROLE_ARN=task_role, BRIDGE_EVENTS_ENABLED="true", BRIDGE_EMAIL_WAKE_ENABLED="true"))
        self.assertEqual(enabled["taskRoleArn"], task_role)
        init, app, health = enabled["containerDefinitions"]
        flags = {item["name"]:item["value"] for item in app["environment"]}
        self.assertEqual(flags["BRIDGE_EVENTS_ENABLED"], "true")
        self.assertEqual(flags["BRIDGE_EMAIL_WAKE_ENABLED"], "true")
        self.assertEqual(app["secrets"], [{"name":"BRIDGE_EMAIL_WAKE_CONFIG", "valueFrom":FIXTURE["RUNTIME_SECRET_ARN"]+":email_wake_config::"}])
        self.assertNotIn("secrets", health)
        self.assertEqual(len(init["secrets"]), 4)
        for settings in ({"BRIDGE_EMAIL_WAKE_ENABLED":"true"},
                         {"TASK_ROLE_ARN":FIXTURE["EXECUTION_ROLE_ARN"]},
                         {"TASK_ROLE_ARN":task_role.replace("123456789012","999999999999")},
                         {"TASK_ROLE_ARN":"bad"}, {"BRIDGE_EMAIL_WAKE_ENABLED":"yes"},
                         {"BRIDGE_EVENTS_ENABLED":"TRUE"}):
            with self.subTest(settings=settings), self.assertRaises(ValueError):
                renderer.render(dict(FIXTURE, **settings))

    def test_mixed(self):
        out=renderer.render(dict(FIXTURE, AUTH_MODE="mixed"))
        init,app,_=out["containerDefinitions"]
        self.assertTrue(init["secrets"][-1]["valueFrom"].endswith(":tokens::"))
        self.assertEqual(app["environment"][-1]["name"],"BRIDGE_TOKENS_FILE")

    def test_invalid(self):
        for key,value in (("APP_IMAGE","image:latest"),("PUBLIC_HOST","*.example.com"),("DB_HOST","10.0.0.1"),("OAUTH_ISSUER","http://auth.example.com"),("OAUTH_ISSUER","https://user:pass@auth.example.com"),("AUTH_MODE","bearer"),("DB_POOL_SIZE","33"),("AWS_REGION","us-west-2"),("RUNTIME_SECRET_ARN",FIXTURE["RUNTIME_SECRET_ARN"].replace("123456789012","999999999999"))):
            with self.subTest(key=key,value=value), self.assertRaises(ValueError):
                renderer.render(dict(FIXTURE, **{key:value}))
        missing=dict(FIXTURE)
        del missing["APP_IMAGE"]
        with self.assertRaises(ValueError):
            renderer.render(missing)

if __name__=="__main__":
    unittest.main()
