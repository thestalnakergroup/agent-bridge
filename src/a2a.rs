//! A2A 1.0 JSON-RPC text task transport; intentionally no push/streaming claims.
use crate::{
    Principal,
    broker::Broker,
    observability::{RequestAudit, error_category},
    security::PublicOrigin,
};
use anyhow::{Result, bail, ensure};
use axum::{
    Json,
    extract::{Extension, Path, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use serde_json::{Value, json};

fn card(name: &str, origin: &str) -> Value {
    json!({
        "name":name,"description":"An enrolled agent mailbox for explicitly authorized text task handoffs",
        "supportedInterfaces":[{"url":format!("{origin}/agents/{name}/a2a"),"protocolBinding":"JSONRPC","protocolVersion":"1.0"}],
        "version":env!("CARGO_PKG_VERSION"),"capabilities":{"streaming":false,"pushNotifications":false,"extendedAgentCard":false},
        "securitySchemes":{"bearer":{"httpAuthSecurityScheme":{"scheme":"Bearer"}}},
        "securityRequirements":[{"schemes":{"bearer":{"list":[]}}}],
        "defaultInputModes":["text/plain"],"defaultOutputModes":["text/plain"],
        "skills":[{"id":"text-task-handoff","name":"Text task handoff","description":"Submit and track an owner-approved text task. The enrolled agent processes it through its configured client.","tags":["coordination","tasks","handoff"]}]
    })
}
pub async fn discover(
    State(broker): State<Broker>,
    Extension(p): Extension<Principal>,
    Extension(audit): Extension<RequestAudit>,
    Path(target): Path<String>,
    Extension(origin): Extension<PublicOrigin>,
) -> Response {
    if !broker.known_peer(&p.0, &target) {
        audit.operation("discover", Some("not_found"), None);
        return StatusCode::NOT_FOUND.into_response();
    }
    audit.operation("discover", None, None);
    Json(card(&target, &origin.0)).into_response()
}
fn view(v: &Value) -> Value {
    let t = &v["task"];
    let state = match t["status"].as_str().unwrap_or("") {
        "pending" => "TASK_STATE_SUBMITTED",
        "accepted" | "in_progress" => "TASK_STATE_WORKING",
        "needs_input" => "TASK_STATE_INPUT_REQUIRED",
        "completed" => "TASK_STATE_COMPLETED",
        "declined" => "TASK_STATE_REJECTED",
        "canceled" => "TASK_STATE_CANCELED",
        _ => "TASK_STATE_UNSPECIFIED",
    };
    let mut out = json!({"id":t["id"],"contextId":v["context"],"status":{"state":state}});
    let history = v["messages"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .map(|m| {
            json!({"messageId":m["id"],"contextId":v["context"],"taskId":t["id"],
        "role":if m["sender"]==t["sender"]{"ROLE_USER"}else{"ROLE_AGENT"},
        "parts":[{"text":m["body"]}]})
        })
        .collect::<Vec<_>>();
    if !history.is_empty() {
        out["history"] = json!(history)
    }
    if let Some(m) = v["messages"].as_array().and_then(|m| {
        m.iter().rev().find(|m| {
            m["sender"] == t["recipient"]
                && m["kind"].as_str().is_some_and(|k| k.starts_with("task_"))
        })
    }) {
        out["status"]["message"] = json!({"messageId":m["id"],"contextId":v["context"],"taskId":t["id"],"role":"ROLE_AGENT","parts":[{"text":m["body"]}]})
    }
    if !v["output"].is_null() {
        out["artifacts"] = json!([{"artifactId":v["output"]["id"],"name":"Task result","parts":[{"text":v["output"]["body"]}]}])
    }
    out
}
fn call(
    broker: &Broker,
    requester: &str,
    target: &str,
    method: &str,
    params: Value,
) -> Result<Value> {
    ensure!(broker.known_peer(requester, target), "Task not found");
    ensure!(params.is_object(), "Invalid parameters");
    match method {
        "SendMessage" => {
            let message = &params["message"];
            ensure!(
                message["role"] == "ROLE_USER",
                "Only client ROLE_USER messages are accepted"
            );
            ensure!(
                message["referenceTaskIds"].is_null() || message["referenceTaskIds"] == json!([]),
                "Unsupported references"
            );
            // Async only; reject rather than pretending to process blocking or push options.
            ensure!(
                params["configuration"]["returnImmediately"] == true,
                "Unsupported blocking mode"
            );
            if let Some(config) = params["configuration"].as_object() {
                ensure!(
                    config.keys().all(|k| matches!(
                        k.as_str(),
                        "acceptedOutputModes" | "historyLength" | "returnImmediately"
                    )),
                    "Unsupported configuration"
                );
                ensure!(
                    config.get("blocking") != Some(&json!(true))
                        && config.get("returnImmediately") != Some(&json!(false)),
                    "Unsupported blocking mode"
                );
                if let Some(modes) = config.get("acceptedOutputModes") {
                    ensure!(
                        modes
                            .as_array()
                            .is_some_and(|v| v.is_empty() || v.contains(&json!("text/plain"))),
                        "Unsupported content type"
                    );
                }
            }
            let parts = message["parts"]
                .as_array()
                .ok_or_else(|| anyhow::anyhow!("Text parts required"))?;
            ensure!(!parts.is_empty(), "Text parts required");
            let mut body = vec![];
            for p in parts {
                let obj = p
                    .as_object()
                    .ok_or_else(|| anyhow::anyhow!("Unsupported content type"))?;
                ensure!(
                    obj.keys()
                        .all(|k| matches!(k.as_str(), "text" | "mediaType" | "metadata")),
                    "Unsupported content type"
                );
                ensure!(
                    p["mediaType"].is_null() || p["mediaType"] == "text/plain",
                    "Unsupported content type"
                );
                body.push(
                    p["text"]
                        .as_str()
                        .ok_or_else(|| anyhow::anyhow!("Unsupported content type"))?,
                );
            }
            let history = match params["configuration"].get("historyLength") {
                None => 100,
                Some(x) => x
                    .as_i64()
                    .ok_or_else(|| anyhow::anyhow!("Invalid history length"))?,
            };
            ensure!((0..=100).contains(&history), "Invalid history length");
            let result=broker.a2a_send(requester,target,json!({"messageId":message["messageId"],"body":body.join("\n"),"taskId":message["taskId"],"contextId":message["contextId"]}))?;
            let tid = result["task"]["id"]
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("Invalid task"))?;
            Ok(json!({"task":view(&broker.a2a_get(requester,target,tid,history)?)}))
        }
        "GetTask" => {
            let id = params["id"]
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("Task ID required"))?;
            let history = match params.get("historyLength") {
                None => 100,
                Some(x) => x
                    .as_i64()
                    .ok_or_else(|| anyhow::anyhow!("Invalid history length"))?,
            };
            ensure!((0..=100).contains(&history), "Invalid history length");
            Ok(view(&broker.a2a_get(requester, target, id, history)?))
        }
        "ListTasks" => {
            ensure!(
                params.as_object().unwrap().keys().all(|k| matches!(
                    k.as_str(),
                    "pageSize" | "pageToken" | "historyLength" | "status" | "contextId"
                )),
                "Unsupported filter"
            );
            let data = broker.a2a_list(requester, target, &params)?;
            Ok(
                json!({"tasks":data["views"].as_array().unwrap_or(&vec![]).iter().map(view).collect::<Vec<_>>(),"totalSize":data["totalSize"],"pageSize":data["pageSize"],"nextPageToken":data["nextPageToken"]}),
            )
        }
        "CancelTask" => {
            let id = params["id"]
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("Task ID required"))?;
            Ok(view(&broker.a2a_cancel(requester, target, id)?))
        }
        "SendStreamingMessage" | "SubscribeToTask" => bail!("Unsupported operation"),
        _ => bail!("Method not found"),
    }
}
fn err(id: Value, code: i64, message: &str) -> Value {
    json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message}})
}
pub async fn rpc(
    State(broker): State<Broker>,
    Extension(p): Extension<Principal>,
    Extension(audit): Extension<RequestAudit>,
    Path(target): Path<String>,
    headers: HeaderMap,
    req: std::result::Result<Json<Value>, JsonRejection>,
) -> Response {
    let Json(req) = match req {
        Ok(req) => req,
        Err(e) => {
            audit.operation("rpc", Some("invalid_input"), None);
            return e.into_response();
        }
    };
    let id = req["id"].clone();
    if req["jsonrpc"] != "2.0" || !(id.is_string() || id.is_number()) || !req["method"].is_string()
    {
        audit.operation("rpc", Some("invalid_request"), None);
        return Json(err(Value::Null, -32600, "Invalid request")).into_response();
    }
    let method = req["method"].as_str().unwrap_or("").to_owned();
    let action = match method.as_str() {
        "SendMessage" => "SendMessage",
        "GetTask" => "GetTask",
        "ListTasks" => "ListTasks",
        "CancelTask" => "CancelTask",
        _ => "unknown",
    };
    if headers.get("a2a-version").and_then(|v| v.to_str().ok()) != Some("1.0") {
        audit.operation(action, Some("unsupported_version"), None);
        return Json(err(id, -32009, "Only A2A-Version 1.0 is supported")).into_response();
    }
    let params = req.get("params").cloned().unwrap_or(json!({}));
    let result =
        tokio::task::spawn_blocking(move || call(&broker, &p.0, &target, &method, params)).await;
    match &result {
        Ok(Ok(v)) => audit.operation(action, None, Some(v)),
        Ok(Err(e)) => audit.operation(action, Some(error_category(e)), None),
        Err(_) => audit.operation(action, Some("worker"), None),
    }
    Json(match result {
        Ok(Ok(result)) => json!({"jsonrpc":"2.0","id":id,"result":result}),
        Ok(Err(e)) => {
            let msg = e.to_string();
            let (code, message) = if e.downcast_ref::<postgres::Error>().is_some()
                || e.downcast_ref::<crate::database::DatabaseError>().is_some()
            {
                (-32603, "Database operation failed")
            } else {
                match msg.as_str() {
                    "Task not found" | "Context not found" => (-32001, "Task or context not found"),
                    "Task is not cancelable" => (-32002, "Task is not cancelable"),
                    "Task is terminal"
                    | "Unsupported operation"
                    | "Unsupported configuration"
                    | "Unsupported filter"
                    | "Unsupported blocking mode"
                    | "Unsupported references" => (-32004, msg.as_str()),
                    "Unsupported content type" => (-32005, msg.as_str()),
                    "Method not found" => (-32601, msg.as_str()),
                    _ => (-32602, msg.as_str()),
                }
            };
            err(id, code, message)
        }
        Err(_) => err(id, -32603, "Worker failed"),
    })
    .into_response()
}
