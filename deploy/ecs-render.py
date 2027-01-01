#!/usr/bin/env python3
"""Render account-neutral ECS template without reading secrets or calling AWS."""
import json
import os
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
PLACEHOLDER = re.compile(r"\$\{([A-Z_]+)\}")
HOST = r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?"
REGION = r"[a-z]{2}(?:-gov)?-[a-z]+-\d"
PARTITION = r"aws(?:-us-gov|-cn)?"

def checked(env, key, pattern=None, default=None):
    value = env.get(key, default)
    if not isinstance(value, str) or not value or len(value) > 512 or any(ord(c) < 32 or ord(c) >= 127 for c in value):
        raise ValueError(f"Missing or invalid {key}")
    if pattern and not re.fullmatch(pattern, value):
        raise ValueError(f"Invalid {key}")
    return value

def render(env):
    v = {}
    v["AWS_REGION"] = checked(env, "AWS_REGION", REGION)
    v["TASK_FAMILY"] = checked(env, "TASK_FAMILY", r"[a-zA-Z0-9_-]{1,255}", "agent-bridge")
    v["EXECUTION_ROLE_ARN"] = checked(env, "EXECUTION_ROLE_ARN", rf"arn:{PARTITION}:iam::\d{{12}}:role/[a-zA-Z0-9+=,.@_/-]+")
    v["RUNTIME_SECRET_ARN"] = checked(env, "RUNTIME_SECRET_ARN", rf"arn:{PARTITION}:secretsmanager:{REGION}:\d{{12}}:secret:[a-zA-Z0-9/_+=.@-]+-[a-zA-Z0-9]{{6}}")
    v["APP_IMAGE"] = checked(env, "APP_IMAGE", rf"\d{{12}}\.dkr\.ecr\.{REGION}\.amazonaws\.com(?:\.cn)?/[a-z0-9][a-z0-9._/-]*@sha256:[0-9a-f]{{64}}")
    role = v["EXECUTION_ROLE_ARN"].split(":")
    secret = v["RUNTIME_SECRET_ARN"].split(":")
    image = v["APP_IMAGE"].split(".")
    if role[1] != secret[1] or role[4] != secret[4] or role[4] != image[0] or secret[3] != v["AWS_REGION"] or image[3] != v["AWS_REGION"]:
        raise ValueError("Execution role, image and secret must share the selected region/account")
    # Optional application task role is separate from the credential/init
    # execution role. Enabled email sends require the narrow task role.
    task_role = env.get("TASK_ROLE_ARN") or ""
    if task_role:
        task_role = checked({"TASK_ROLE_ARN": task_role}, "TASK_ROLE_ARN", rf"arn:{PARTITION}:iam::\d{{12}}:role/[a-zA-Z0-9+=,.@_/-]+")
        task_parts = task_role.split(":")
        if task_parts[1] != role[1] or task_parts[4] != role[4] or task_role == v["EXECUTION_ROLE_ARN"]:
            raise ValueError("Task role must be a separate IAM role in the selected account")
    events_enabled = checked({"BRIDGE_EVENTS_ENABLED": env.get("BRIDGE_EVENTS_ENABLED") or "false"}, "BRIDGE_EVENTS_ENABLED", r"true|false")
    email_enabled = checked({"BRIDGE_EMAIL_WAKE_ENABLED": env.get("BRIDGE_EMAIL_WAKE_ENABLED") or "false"}, "BRIDGE_EMAIL_WAKE_ENABLED", r"true|false")
    if email_enabled == "true" and not task_role:
        raise ValueError("Email wake requires a separate TASK_ROLE_ARN")
    v["LOG_GROUP"] = checked(env, "LOG_GROUP", r"/[a-zA-Z0-9._/#-]+", "/aws/ecs/agent-bridge")
    v["DB_HOST"] = checked(env, "DB_HOST", HOST)
    if not v["DB_HOST"].endswith((".rds.amazonaws.com", ".rds.amazonaws.com.cn")):
        raise ValueError("DB_HOST must be the AWS RDS writer endpoint, not an IP or custom alias")
    v["PUBLIC_HOST"] = checked(env, "PUBLIC_HOST", HOST)
    v["AUTH_MODE"] = checked(env, "AUTH_MODE", r"oauth|mixed", "oauth")
    v["DB_POOL_SIZE"] = checked(env, "DB_POOL_SIZE", r"[1-9][0-9]?", "4")
    if int(v["DB_POOL_SIZE"]) > 32:
        raise ValueError("DB_POOL_SIZE must not exceed 32")
    v["OAUTH_ISSUER"] = checked(env, "OAUTH_ISSUER")
    try:
        u = urlsplit(v["OAUTH_ISSUER"])
        port = u.port
    except ValueError:
        raise ValueError("Invalid OAUTH_ISSUER") from None
    if u.scheme != "https" or not u.hostname or not re.fullmatch(HOST, u.hostname) or u.username or u.password or u.query or u.fragment or port not in (None,443) or " " in v["OAUTH_ISSUER"] or "?" in v["OAUTH_ISSUER"] or "#" in v["OAUTH_ISSUER"]:
        raise ValueError("OAUTH_ISSUER must be an explicit HTTPS issuer without credentials, query or fragment")

    def replace(obj):
        if isinstance(obj, str):
            return PLACEHOLDER.sub(lambda m: v[m.group(1)], obj)
        if isinstance(obj, list):
            return [replace(x) for x in obj]
        if isinstance(obj, dict):
            return {k: replace(x) for k, x in obj.items()}
        return obj

    out = replace(json.loads((ROOT / "ecs-task-definition.json").read_text()))
    init, app, _ = out["containerDefinitions"]
    if task_role:
        out["taskRoleArn"] = task_role
    app["environment"].extend([
        {"name": "BRIDGE_EVENTS_ENABLED", "value": events_enabled},
        {"name": "BRIDGE_EMAIL_WAKE_ENABLED", "value": email_enabled},
    ])
    if email_enabled == "true":
        app.setdefault("secrets", []).append({"name": "BRIDGE_EMAIL_WAKE_CONFIG", "valueFrom": v["RUNTIME_SECRET_ARN"] + ":email_wake_config::"})
    if v["AUTH_MODE"] == "mixed":
        init["secrets"].append({"name": "TOKENS_VALUE", "valueFrom": v["RUNTIME_SECRET_ARN"] + ":tokens::"})
        app["environment"].append({"name": "BRIDGE_TOKENS_FILE", "value": "/run/bridge-secrets/tokens.json"})
    return out

def main():
    try:
        print(json.dumps(render(os.environ), indent=2))
    except (ValueError, KeyError, OSError) as exc:
        # Never print operator-supplied values.
        print(f"Cannot render ECS definition: {exc}" if isinstance(exc, ValueError) else "Cannot render ECS definition", file=sys.stderr)
        return 2
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
